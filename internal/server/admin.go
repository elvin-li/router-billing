package server

import (
	"context"
	"crypto/rand"
	"database/sql"
	"encoding/hex"
	"errors"
	"fmt"
	"log"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"time"

	"router-billing/internal/db"
	"router-billing/internal/models"
	"router-billing/internal/notify"
)

const (
	adminCookieName    = "rb_admin"
	adminPendingCookie = "rb_admin_pending"
)

// deviceView represents one row in the /admin/devices table.
type deviceView struct {
	MAC       string
	IP        string
	Hostname  string
	Online    bool
	LastSeen  time.Time
	Known     bool
	Active    bool
	Label     string
	ExpiresAt time.Time
	Bytes     uint64
	Packets   uint64
}

func (a *App) handleAdminLogin(w http.ResponseWriter, r *http.Request) {
	if r.Method == http.MethodGet {
		a.render(w, "admin_login.html", map[string]any{"Error": ""})
		return
	}
	if r.Method != http.MethodPost {
		http.Error(w, "method", http.StatusMethodNotAllowed)
		return
	}
	if err := r.ParseForm(); err != nil {
		http.Error(w, "form", http.StatusBadRequest)
		return
	}
	u := r.PostForm.Get("username")
	p := r.PostForm.Get("password")
	ip := clientIP(r)
	if !a.adminLoginLimiter.allow(ip) {
		a.render(w, "admin_login.html", map[string]any{"Error": "尝试过于频繁，请稍候再试"})
		return
	}
	if a.adminLoginByUser != nil && !a.adminLoginByUser.allow(u) {
		a.render(w, "admin_login.html", map[string]any{"Error": "尝试过于频繁，请稍候再试"})
		return
	}
	admin, ok := a.Cfg.AuthenticateAdminFull(u, p)
	if !ok {
		a.DB.Audit(r.Context(), "admin-attempt:"+u, "login_failed", "", ip)
		a.render(w, "admin_login.html", map[string]any{"Error": "用户名或密码错误"})
		return
	}

	if admin.TOTPSecret != "" {
		ptok := randomToken(32)
		if err := a.DB.CreateSession(r.Context(), ptok, "pending_2fa", u, nil, 5*time.Minute); err != nil {
			log.Printf("create pending session: %v", err)
			http.Error(w, "internal", http.StatusInternalServerError)
			return
		}
		setCookie(w, r, adminPendingCookie, ptok, "/admin", 300, true)
		http.Redirect(w, r, "/admin/login/2fa", http.StatusSeeOther)
		return
	}

	a.issueAdminSession(w, r, u)
}

func (a *App) issueAdminSession(w http.ResponseWriter, r *http.Request, username string) {
	ttl := a.Cfg.Security.AdminSessionTTL()
	token := randomToken(32)
	if err := a.DB.CreateSession(r.Context(), token, "admin", username, nil, ttl); err != nil {
		log.Printf("create session: %v", err)
		http.Error(w, "internal", http.StatusInternalServerError)
		return
	}
	setCookie(w, r, adminCookieName, token, "/admin", int(ttl.Seconds()), true)
	clearCookie(w, r, adminPendingCookie, "/admin")
	a.DB.Audit(r.Context(), "admin:"+username, "login", "", "ip="+clientIP(r))
	a.maybeAlertAdminLogin(r, username)
	http.Redirect(w, r, "/admin/dashboard", http.StatusSeeOther)
}

func (a *App) maybeAlertAdminLogin(r *http.Request, username string) {
	phone := a.Cfg.SMS.AdminLoginAlertPhone
	if phone == "" || !a.smsAvailable() {
		return
	}
	if !models.ValidPhone(phone) {
		log.Printf("admin-login alert: invalid phone in config (%q), skipping", phone)
		return
	}
	ip := clientIP(r)
	go func() {
		ctx, cancel := context.WithTimeout(context.Background(), 8*time.Second)
		defer cancel()
		body := "【router-billing】管理员 " + username + " 于 " +
			time.Now().Local().Format("01-02 15:04") +
			" 从 " + ip + " 登录。若非本人请立即修改密码。"
		if err := a.SendSMS(ctx, phone, body); err != nil {
			log.Printf("admin-login alert sms %s: %v", phone, err)
			a.DB.Audit(ctx, "system", "admin_login_alert_failed", username,
				"phone="+phone+" err="+err.Error()+" ip="+ip)
			return
		}
		a.DB.Audit(ctx, "system", "admin_login_alert_sent", username,
			"phone="+phone+" ip="+ip)
	}()
}

func (a *App) handleAdminLogout(w http.ResponseWriter, r *http.Request) {
	if tok := cookieValue(r, adminCookieName); tok != "" {
		_ = a.DB.DeleteSession(r.Context(), tok)
	}
	clearCookie(w, r, adminCookieName, "/admin")
	http.Redirect(w, r, "/admin/login", http.StatusSeeOther)
}

func (a *App) requireAdmin(h http.HandlerFunc) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		tok := cookieValue(r, adminCookieName)
		if tok == "" {
			http.Redirect(w, r, "/admin/login", http.StatusSeeOther)
			return
		}
		sess, err := a.DB.GetSession(r.Context(), tok)
		if err != nil {
			http.Error(w, "session", http.StatusInternalServerError)
			return
		}
		if sess == nil || sess.Kind != "admin" {
			http.Redirect(w, r, "/admin/login", http.StatusSeeOther)
			return
		}
		if !verifyCSRF(r) {
			http.Error(w, "CSRF token invalid — please refresh the page and retry", http.StatusForbidden)
			return
		}
		h(w, r)
	}
}

// adminCtx assembles common template context for admin pages, including flash state,
// CSRF token, attention counters, and sidebar badge counts.
func (a *App) adminCtx(r *http.Request, page string, extra map[string]any) map[string]any {
	att, _ := a.DB.Attention(r.Context())
	q := r.URL.Query()
	out := map[string]any{
		"Version":             a.Version,
		"Page":                page,
		"OK":                  q.Get("ok"),
		"Err":                 errLabel(q.Get("err")),
		"CSRFToken":           csrfToken(r),
		"Attention":           att,
		"SidebarBadge_Macs":   att.ExpiringSoon,
		"SidebarBadge_Orders": att.StalePending + att.FailedToday,
		"SidebarBadge_Users":  att.SuspendedUsers,
	}
	for k, v := range extra {
		out[k] = v
	}
	return out
}

func errLabel(code string) string {
	switch code {
	case "", "revoked":
		return ""
	case "invalid_mac":
		return "MAC 格式不正确"
	case "invalid_days":
		return "请选择套餐或填入正整数天数"
	case "internal":
		return "内部错误，请重试"
	case "arp":
		return "无法读取在线设备列表（检查 paid_iface 是否正确）"
	case "refund_confirm":
		return "退款失败：请在确认框中输入完整订单号"
	case "refund_no_order":
		return "退款失败：找不到该订单"
	case "refund_not_paid":
		return "退款失败：只能退款已支付的订单"
	case "refund_failed":
		return "退款失败：请查看服务日志"
	default:
		return code
	}
}

func (a *App) handleAdminMACs(w http.ResponseWriter, r *http.Request) {
	u := r.URL.Query()
	q := strings.TrimSpace(u.Get("q"))
	status := strings.TrimSpace(u.Get("status"))
	macs, err := a.queryFilteredMACs(r.Context(), q, status, 0, 500, 0)
	if err != nil {
		http.Error(w, "db", http.StatusInternalServerError)
		return
	}
	stats, err := a.DB.Stats(r.Context())
	if err != nil {
		log.Printf("stats: %v", err)
	}
	planSales, _ := a.DB.PlanSalesSince(r.Context(), 30)
	a.render(w, "admin_macs.html", a.adminCtx(r, "macs", map[string]any{
		"MACs":      macs,
		"Plans":     a.planViews(r.Context()),
		"Stats":     stats,
		"PlanSales": planSales,
		"Now":       time.Now(),
		"Query":     q,
		"Status":    status,
	}))
}

func (a *App) handleAdminDevices(w http.ResponseWriter, r *http.Request) {
	devices := a.collectDevices(r.Context())
	sortDevices(devices)
	a.render(w, "admin_devices.html", a.adminCtx(r, "devices", map[string]any{
		"Iface":       a.Cfg.PaidIface,
		"Devices":     devices,
		"AutoRefresh": 30,
	}))
}

func sortDevices(d []deviceView) {
	rank := func(v deviceView) int {
		switch {
		case !v.Active && v.Online:
			return 0
		case !v.Active && !v.Online:
			return 1
		case v.Active && v.Online:
			return 2
		default:
			return 3
		}
	}
	for i := 1; i < len(d); i++ {
		for j := i; j > 0 && rank(d[j]) < rank(d[j-1]); j-- {
			d[j], d[j-1] = d[j-1], d[j]
		}
	}
}

// handleAdminUserDetail renders GET /admin/users/detail?id=<id> with profile, MACs, orders, sessions, SMS logs, and audit history.
func (a *App) handleAdminUserDetail(w http.ResponseWriter, r *http.Request) {
	id, _ := strconv.ParseInt(r.URL.Query().Get("id"), 10, 64)
	if id == 0 {
		http.Redirect(w, r, "/admin/users?err=internal", http.StatusSeeOther)
		return
	}
	user, err := a.DB.GetUser(r.Context(), id)
	if err != nil || user == nil {
		http.Redirect(w, r, "/admin/users?err=internal", http.StatusSeeOther)
		return
	}
	macs, _ := a.DB.ListMACsForUser(r.Context(), id)
	orders, _ := a.DB.ListOrdersForUser(r.Context(), id, 50)
	sessions, _ := a.DB.ListSessionsForUser(r.Context(), id)
	activity, _ := a.DB.SearchAudit(r.Context(), db.AuditFilter{
		Actor: ":" + user.Phone,
		Limit: 30,
	})
	backupCount := 0
	if user.TOTPSecret != "" {
		codes, _ := a.DB.ListBackupCodes(r.Context(), id)
		for _, c := range codes {
			if c.UsedAt == nil {
				backupCount++
			}
		}
	}
	trustedDevices, _ := a.DB.ListTrustedDevices(r.Context(), id)
	smsLogs, _ := a.DB.SearchSMSLogs(r.Context(), db.SMSLogFilter{
		Phone: user.Phone,
		Limit: 30,
	})
	a.render(w, "admin_user_detail.html", a.adminCtx(r, "users", map[string]any{
		"User":            user,
		"MACs":            macs,
		"Orders":          orders,
		"Sessions":        sessions,
		"Activity":        formatActivity(activity),
		"BackupRemaining": backupCount,
		"TrustedDevices":  trustedDevices,
		"SMSLogs":         smsLogs,
		"SMSAvailable":    a.smsAvailable(),
		"SMSProvider":     a.smsProviderName(),
	}))
}

// handleAdminDashboard renders GET /admin/dashboard with operational KPIs, MoM deltas, plan sales, and recent audit activity.
func (a *App) handleAdminDashboard(w http.ResponseWriter, r *http.Request) {
	stats, _ := a.DB.Stats(r.Context())
	snap, _ := a.DB.DashboardSnapshot(r.Context())
	planSales, _ := a.DB.PlanSalesSince(r.Context(), 30)
	recent, _ := a.DB.SearchAudit(r.Context(), db.AuditFilter{Limit: 10})

	a.render(w, "admin_dashboard.html", a.adminCtx(r, "dashboard", map[string]any{
		"Stats":      stats,
		"Snapshot":   snap,
		"PlanSales":  planSales,
		"Recent":     recent,
		"RevenueMoM": momDelta(snap.Month30RevenueCents, snap.PrevMonth30RevenueCents),
		"OrdersMoM":  momDelta(snap.Month30PaidOrders, snap.PrevMonth30PaidOrders),
		"UsersMoM":   momDelta(snap.Month30NewUsers, snap.PrevMonth30NewUsers),
	}))
}

type momDeltaInfo struct {
	Percent   int
	Direction string // "up" | "down" | "flat" | "new" | "gone"
	HasPrev   bool
}

// momDelta computes a rounded month-over-month percentage change and direction tag.
func momDelta(curr, prev int) momDeltaInfo {
	if prev == 0 && curr == 0 {
		return momDeltaInfo{Direction: "flat"}
	}
	if prev == 0 {
		return momDeltaInfo{Direction: "new"}
	}
	if curr == 0 {
		return momDeltaInfo{Percent: -100, Direction: "gone", HasPrev: true}
	}
	num := (curr - prev) * 100
	pct := num / prev
	rem := num % prev
	if rem*2 >= prev {
		pct++
	} else if -rem*2 >= prev {
		pct--
	}
	switch {
	case pct > 0:
		return momDeltaInfo{Percent: pct, Direction: "up", HasPrev: true}
	case pct < 0:
		return momDeltaInfo{Percent: pct, Direction: "down", HasPrev: true}
	default:
		return momDeltaInfo{Direction: "flat", HasPrev: true}
	}
}

func (a *App) handleAdminUsers(w http.ResponseWriter, r *http.Request) {
	u := r.URL.Query()
	q := strings.TrimSpace(u.Get("q"))
	users, err := a.DB.SearchUsers(r.Context(), q, 200)
	if err != nil {
		http.Error(w, "db", http.StatusInternalServerError)
		return
	}
	macCount, _ := a.DB.CountMACsByUser(r.Context())
	if macCount == nil {
		macCount = map[int64]int{}
	}
	a.render(w, "admin_users.html", a.adminCtx(r, "users", map[string]any{
		"Users":        users,
		"MacCount":     macCount,
		"Query":        q,
		"Query0":       queryFirstMap(u),
		"SMSAvailable": a.smsAvailable(),
		"SMSProvider":  a.smsProviderName(),
	}))
}

// handleAdminUserSuspend toggles user suspension and revokes active sessions on suspend.
func (a *App) handleAdminUserSuspend(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		http.Redirect(w, r, "/admin/users", http.StatusSeeOther)
		return
	}
	if err := r.ParseForm(); err != nil {
		http.Error(w, "form", http.StatusBadRequest)
		return
	}
	id, _ := strconv.ParseInt(r.PostForm.Get("id"), 10, 64)
	suspend := r.PostForm.Get("suspended") == "1"
	if id == 0 {
		http.Redirect(w, r, "/admin/users?err=internal", http.StatusSeeOther)
		return
	}
	if err := a.DB.SuspendUser(r.Context(), id, suspend); err != nil {
		log.Printf("suspend user %d: %v", id, err)
		http.Redirect(w, r, "/admin/users?err=internal", http.StatusSeeOther)
		return
	}
	action := "user_unsuspend"
	detail := ""
	if suspend {
		action = "user_suspend"
		killed, err := a.DB.DeleteSessionsByUserID(r.Context(), id)
		if err != nil {
			log.Printf("suspend user %d: kill sessions: %v", id, err)
		}
		detail = fmt.Sprintf("killed_sessions=%d", killed)
	}
	a.DB.Audit(r.Context(), "admin", action, strconv.FormatInt(id, 10), detail)
	http.Redirect(w, r, "/admin/users?ok=1", http.StatusSeeOther)
}

// handleAdminUserReset2FA clears a user's TOTP configuration and active sessions.
func (a *App) handleAdminUserReset2FA(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		http.Redirect(w, r, "/admin/users", http.StatusSeeOther)
		return
	}
	if err := r.ParseForm(); err != nil {
		http.Error(w, "form", http.StatusBadRequest)
		return
	}
	id, _ := strconv.ParseInt(r.PostForm.Get("id"), 10, 64)
	if id == 0 {
		http.Redirect(w, r, "/admin/users?err=internal", http.StatusSeeOther)
		return
	}
	user, _ := a.DB.GetUser(r.Context(), id)
	if user == nil {
		http.Redirect(w, r, "/admin/users?err=internal", http.StatusSeeOther)
		return
	}
	if err := a.DB.ClearUserTOTP(r.Context(), id); err != nil {
		log.Printf("admin clear user totp %d: %v", id, err)
		http.Redirect(w, r, "/admin/users?err=internal", http.StatusSeeOther)
		return
	}
	_, _ = a.DB.DeleteSessionsByUserID(r.Context(), id)
	idStr := strconv.FormatInt(id, 10)
	a.DB.Audit(r.Context(), "admin", "user_reset_2fa", idStr,
		"phone="+user.Phone+" ip="+clientIP(r))
	http.Redirect(w, r, "/admin/users?ok=reset_2fa&reset_uid="+idStr, http.StatusSeeOther)
}

// handleAdminUserResetPassword sets a temporary 10-character password, revokes sessions,
// and delivers it via SMS or inline flash.
func (a *App) handleAdminUserResetPassword(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		http.Redirect(w, r, "/admin/users", http.StatusSeeOther)
		return
	}
	if err := r.ParseForm(); err != nil {
		http.Error(w, "form", http.StatusBadRequest)
		return
	}
	id, _ := strconv.ParseInt(r.PostForm.Get("id"), 10, 64)
	if id == 0 {
		http.Redirect(w, r, "/admin/users?err=internal", http.StatusSeeOther)
		return
	}
	tmpPwd := randomPassword(10)
	hash, err := bcryptHash(tmpPwd)
	if err != nil {
		http.Redirect(w, r, "/admin/users?err=internal", http.StatusSeeOther)
		return
	}
	if err := a.DB.UpdateUserPassword(r.Context(), id, hash); err != nil {
		log.Printf("reset user %d password: %v", id, err)
		http.Redirect(w, r, "/admin/users?err=internal", http.StatusSeeOther)
		return
	}
	_, _ = a.DB.DeleteSessionsByUserID(r.Context(), id)
	idStr := strconv.FormatInt(id, 10)
	ip := clientIP(r)

	if r.PostForm.Get("via_sms") == "1" && a.smsAvailable() {
		if user, err := a.DB.GetUser(r.Context(), id); err == nil && user != nil {
			if sErr := a.SendSMS(r.Context(), user.Phone, tmpPwd); sErr == nil {
				a.DB.Audit(r.Context(), "admin", "user_reset_password", idStr,
					"via=sms provider="+a.SMS.Name()+" ip="+ip)
				http.Redirect(w, r, "/admin/users?ok=reset_sms&reset_uid="+idStr, http.StatusSeeOther)
				return
			} else {
				log.Printf("reset-password sms %s: %v — falling back to inline display", user.Phone, sErr)
			}
		}
	}
	a.DB.Audit(r.Context(), "admin", "user_reset_password", idStr, "via=inline ip="+ip)
	http.Redirect(w, r, "/admin/users?reset_pwd="+url.QueryEscape(tmpPwd)+"&reset_uid="+idStr, http.StatusSeeOther)
}

func (a *App) handleAdminUserDelete(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		http.Redirect(w, r, "/admin/users", http.StatusSeeOther)
		return
	}
	if err := r.ParseForm(); err != nil {
		http.Error(w, "form", http.StatusBadRequest)
		return
	}
	id, _ := strconv.ParseInt(r.PostForm.Get("id"), 10, 64)
	if id == 0 {
		http.Redirect(w, r, "/admin/users?err=internal", http.StatusSeeOther)
		return
	}
	if err := a.DB.DeleteUser(r.Context(), id); err != nil {
		log.Printf("delete user %d: %v", id, err)
		http.Redirect(w, r, "/admin/users?err=internal", http.StatusSeeOther)
		return
	}
	a.DB.Audit(r.Context(), "admin", "user_delete", strconv.FormatInt(id, 10), "")
	http.Redirect(w, r, "/admin/users?ok=1", http.StatusSeeOther)
}

func (a *App) resolveFormDays(ctx context.Context, r *http.Request) int {
	days, _ := strconv.Atoi(r.PostForm.Get("days"))
	if days <= 0 {
		if p, ok := a.effectivePlans(ctx)[r.PostForm.Get("plan")]; ok {
			days = p.Days
		}
	}
	return days
}

func (a *App) handleAdminMACAdd(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		http.Redirect(w, r, "/admin/macs", http.StatusSeeOther)
		return
	}
	if err := r.ParseForm(); err != nil {
		http.Error(w, "form", http.StatusBadRequest)
		return
	}
	mac, ok := models.NormalizeMAC(r.PostForm.Get("mac"))
	if !ok {
		http.Redirect(w, r, redirectBack(r, "err=invalid_mac"), http.StatusSeeOther)
		return
	}
	days := a.resolveFormDays(r.Context(), r)
	if days <= 0 {
		http.Redirect(w, r, redirectBack(r, "err=invalid_days"), http.StatusSeeOther)
		return
	}
	label := strings.TrimSpace(r.PostForm.Get("label"))
	if label == "" {
		label = "manual"
	}
	if _, err := a.MACSvc.Extend(r.Context(), mac, label, days, nil); err != nil {
		log.Printf("admin extend %s: %v", mac, err)
		http.Redirect(w, r, redirectBack(r, "err=internal"), http.StatusSeeOther)
		return
	}
	a.DB.Audit(r.Context(), "admin", "grant", mac, fmt.Sprintf("days=%d label=%s ip=%s", days, label, clientIP(r)))
	a.Notifier.Send(notify.Event{Type: "grant", Actor: "admin", MAC: mac, Days: days, Detail: label})
	http.Redirect(w, r, redirectBack(r, "ok=1"), http.StatusSeeOther)
}

func (a *App) handleAdminMACDelete(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		http.Redirect(w, r, "/admin/macs", http.StatusSeeOther)
		return
	}
	if err := r.ParseForm(); err != nil {
		http.Error(w, "form", http.StatusBadRequest)
		return
	}
	mac, ok := models.NormalizeMAC(r.PostForm.Get("mac"))
	if !ok {
		http.Redirect(w, r, redirectBack(r, "err=invalid_mac"), http.StatusSeeOther)
		return
	}
	if err := a.MACSvc.Delete(r.Context(), mac); err != nil {
		log.Printf("admin delete %s: %v", mac, err)
	}
	a.DB.Audit(r.Context(), "admin", "revoke", mac, "ip="+clientIP(r))
	a.Notifier.Send(notify.Event{Type: "revoke", Actor: "admin", MAC: mac})
	http.Redirect(w, r, redirectBack(r, "ok=1"), http.StatusSeeOther)
}

func (a *App) handleAdminMACBulk(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		http.Redirect(w, r, "/admin/macs", http.StatusSeeOther)
		return
	}
	if err := r.ParseForm(); err != nil {
		http.Error(w, "form", http.StatusBadRequest)
		return
	}
	action := r.PostForm.Get("action")
	rawMacs := r.PostForm["mac"]
	if len(rawMacs) == 0 || action == "" {
		http.Redirect(w, r, "/admin/macs", http.StatusSeeOther)
		return
	}
	macs := make([]string, 0, len(rawMacs))
	for _, m := range rawMacs {
		if norm, ok := models.NormalizeMAC(m); ok {
			macs = append(macs, norm)
		}
	}
	if len(macs) == 0 {
		http.Redirect(w, r, "/admin/macs?err=invalid_mac", http.StatusSeeOther)
		return
	}
	var okCount, failCount int
	switch action {
	case "delete":
		for _, m := range macs {
			if err := a.MACSvc.Delete(r.Context(), m); err != nil {
				log.Printf("bulk delete %s: %v", m, err)
				failCount++
			} else {
				okCount++
			}
		}
	case "extend":
		days, _ := strconv.Atoi(r.PostForm.Get("days"))
		if days <= 0 {
			http.Redirect(w, r, "/admin/macs?err=invalid_days", http.StatusSeeOther)
			return
		}
		for _, m := range macs {
			if _, err := a.MACSvc.Extend(r.Context(), m, "", days, nil); err != nil {
				log.Printf("bulk extend %s: %v", m, err)
				failCount++
			} else {
				okCount++
			}
		}
	default:
		http.Redirect(w, r, "/admin/macs?err=invalid_days", http.StatusSeeOther)
		return
	}
	a.DB.Audit(r.Context(), "admin", "bulk_"+action, "",
		fmt.Sprintf("ok=%d fail=%d", okCount, failCount))
	http.Redirect(w, r, fmt.Sprintf("/admin/macs?ok=bulk&ok_n=%d&fail_n=%d", okCount, failCount), http.StatusSeeOther)
}

func (a *App) handleAdminMACExtend(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		http.Redirect(w, r, "/admin/macs", http.StatusSeeOther)
		return
	}
	if err := r.ParseForm(); err != nil {
		http.Error(w, "form", http.StatusBadRequest)
		return
	}
	mac, ok := models.NormalizeMAC(r.PostForm.Get("mac"))
	if !ok {
		http.Redirect(w, r, redirectBack(r, "err=invalid_mac"), http.StatusSeeOther)
		return
	}
	days := a.resolveFormDays(r.Context(), r)
	if days <= 0 {
		http.Redirect(w, r, redirectBack(r, "err=invalid_days"), http.StatusSeeOther)
		return
	}
	if _, err := a.MACSvc.Extend(r.Context(), mac, "", days, nil); err != nil {
		log.Printf("admin extend %s: %v", mac, err)
		http.Redirect(w, r, redirectBack(r, "err=internal"), http.StatusSeeOther)
		return
	}
	a.DB.Audit(r.Context(), "admin", "extend", mac,
		"days="+strconv.Itoa(days)+" ip="+clientIP(r))
	http.Redirect(w, r, redirectBack(r, "ok=1"), http.StatusSeeOther)
}

// handleAdminMACRevoke marks a MAC as blocked and evicts it from the firewall set while retaining its DB row.
func (a *App) handleAdminMACRevoke(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		http.Redirect(w, r, "/admin/macs", http.StatusSeeOther)
		return
	}
	if err := r.ParseForm(); err != nil {
		http.Error(w, "form", http.StatusBadRequest)
		return
	}
	mac, ok := models.NormalizeMAC(r.PostForm.Get("mac"))
	if !ok {
		http.Redirect(w, r, redirectBack(r, "err=invalid_mac"), http.StatusSeeOther)
		return
	}
	if err := a.MACSvc.Revoke(r.Context(), mac); err != nil {
		log.Printf("admin revoke %s: %v", mac, err)
		http.Redirect(w, r, redirectBack(r, "err=internal"), http.StatusSeeOther)
		return
	}
	a.DB.Audit(r.Context(), "admin", "revoke", mac, "ip="+clientIP(r))
	http.Redirect(w, r, redirectBack(r, "ok=revoked"), http.StatusSeeOther)
}

func (a *App) handleAdminOrders(w http.ResponseWriter, r *http.Request) {
	u := r.URL.Query()
	orders, err := a.queryOrdersFromValues(r.Context(), u, 200, 1000)
	if err != nil {
		http.Error(w, "db", http.StatusInternalServerError)
		return
	}
	a.render(w, "admin_orders.html", a.adminCtx(r, "orders", map[string]any{
		"Orders": orders,
		"Query":  strings.TrimSpace(u.Get("q")),
		"Status": strings.TrimSpace(u.Get("status")),
		"Since":  strings.TrimSpace(u.Get("since")),
		"Until":  strings.TrimSpace(u.Get("until")),
		"UserID": strings.TrimSpace(u.Get("user_id")),
		"Query0": queryFirstMap(u),
	}))
}

// handleAdminMACDetail renders GET /admin/macs/detail?mac=... with owner, sighting, order, and audit timeline data.
func (a *App) handleAdminMACDetail(w http.ResponseWriter, r *http.Request) {
	macStr := strings.TrimSpace(r.URL.Query().Get("mac"))
	if macStr == "" {
		http.Redirect(w, r, "/admin/macs", http.StatusSeeOther)
		return
	}
	normalized, ok := models.NormalizeMAC(macStr)
	if !ok {
		http.Redirect(w, r, "/admin/macs?err=bad_mac", http.StatusSeeOther)
		return
	}
	m, err := a.DB.GetMAC(r.Context(), normalized)
	if err != nil || m == nil {
		http.Redirect(w, r, "/admin/macs?err=not_found", http.StatusSeeOther)
		return
	}
	var owner *models.User
	if m.UserID != nil {
		owner, _ = a.DB.GetUser(r.Context(), *m.UserID)
	}
	orders, _ := a.DB.SearchOrders(r.Context(), normalized, "", 50)
	timeline, _ := a.DB.SearchAudit(r.Context(), db.AuditFilter{
		Target: normalized,
		Limit:  200,
	})
	sighting, _ := a.DB.GetSightingForMAC(r.Context(), normalized)
	a.render(w, "admin_mac_detail.html", a.adminCtx(r, "macs", map[string]any{
		"MAC":      m,
		"Owner":    owner,
		"Orders":   orders,
		"Timeline": timeline,
		"Sighting": sighting,
	}))
}

// handleAdminOrderDetail renders GET /admin/orders/detail?order_no=... with MAC state, audit rows, and webhook deliveries.
func (a *App) handleAdminOrderDetail(w http.ResponseWriter, r *http.Request) {
	orderNo := strings.TrimSpace(r.URL.Query().Get("order_no"))
	if orderNo == "" {
		http.Redirect(w, r, "/admin/orders", http.StatusSeeOther)
		return
	}
	order, err := a.DB.GetOrder(r.Context(), orderNo)
	if err != nil || order == nil {
		http.Redirect(w, r, "/admin/orders?err=not_found", http.StatusSeeOther)
		return
	}
	mac, _ := a.DB.GetMAC(r.Context(), order.Mac)
	timeline, _ := a.DB.SearchAudit(r.Context(), db.AuditFilter{
		Target: orderNo,
		Limit:  200,
	})
	webhooks, _ := a.DB.SearchWebhookDeliveries(r.Context(), db.WebhookDeliveryFilter{
		MAC:   order.Mac,
		Limit: 20,
	})

	a.render(w, "admin_order_detail.html", a.adminCtx(r, "orders", map[string]any{
		"Order":    order,
		"MAC":      mac,
		"Timeline": timeline,
		"Webhooks": webhooks,
	}))
}

func (a *App) refundOrderAndResync(ctx context.Context, orderNo, reason string) (*models.MAC, error) {
	mac, err := a.DB.MarkOrderRefunded(ctx, orderNo, reason)
	if err != nil {
		return nil, err
	}
	if mac != nil && mac.Status == models.MACExpired {
		go func(macStr string) {
			if err := a.MACSvc.Resync(context.Background()); err != nil {
				log.Printf("refund post-resync: %v", err)
			} else {
				log.Printf("refund: %s expired and removed from firewall", macStr)
			}
		}(mac.Mac)
	}
	return mac, nil
}

// handleAdminOrderRefund marks a paid order refunded, rolls back MAC subscription time, and triggers firewall resync if expired.
func (a *App) handleAdminOrderRefund(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		http.Redirect(w, r, "/admin/orders", http.StatusSeeOther)
		return
	}
	if err := r.ParseForm(); err != nil {
		http.Error(w, "form", http.StatusBadRequest)
		return
	}
	orderNo := strings.TrimSpace(r.PostForm.Get("order_no"))
	confirm := strings.TrimSpace(r.PostForm.Get("confirm_order_no"))
	if orderNo == "" || orderNo != confirm {
		http.Redirect(w, r, "/admin/orders?err=refund_confirm", http.StatusSeeOther)
		return
	}
	reason := truncateStr(r.PostForm.Get("reason"), 200)
	if _, err := a.refundOrderAndResync(r.Context(), orderNo, reason); err != nil {
		log.Printf("refund %s: %v", orderNo, err)
		msg := "refund_failed"
		if strings.Contains(err.Error(), "not found") {
			msg = "refund_no_order"
		} else if strings.Contains(err.Error(), "only paid") {
			msg = "refund_not_paid"
		}
		http.Redirect(w, r, "/admin/orders?err="+msg, http.StatusSeeOther)
		return
	}
	a.DB.Audit(r.Context(), "admin", "order_refunded", orderNo,
		"reason="+reason+" ip="+clientIP(r))
	http.Redirect(w, r, "/admin/orders?ok=refunded", http.StatusSeeOther)
}

// handleAdminOrderCancel atomically transitions a pending order to failed (POST /admin/orders/cancel).
func (a *App) handleAdminOrderCancel(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		http.Redirect(w, r, "/admin/orders", http.StatusSeeOther)
		return
	}
	if err := r.ParseForm(); err != nil {
		http.Error(w, "form", http.StatusBadRequest)
		return
	}
	orderNo := strings.TrimSpace(r.PostForm.Get("order_no"))
	if orderNo == "" {
		http.Redirect(w, r, "/admin/orders?err=missing_order", http.StatusSeeOther)
		return
	}
	if _, err := a.DB.CancelPendingOrder(r.Context(), orderNo); err != nil {
		log.Printf("admin order cancel %s: %v", orderNo, err)
		if errors.Is(err, sql.ErrNoRows) {
			http.Redirect(w, r, "/admin/orders?err=not_found", http.StatusSeeOther)
			return
		}
		http.Redirect(w, r, "/admin/orders?err=not_pending", http.StatusSeeOther)
		return
	}
	a.DB.Audit(r.Context(), "admin", "order_canceled", orderNo,
		"via=ui ip="+clientIP(r))
	http.Redirect(w, r, "/admin/orders?ok=canceled", http.StatusSeeOther)
}

// handleAdminOrderCancelStale marks pending orders older than hours (default 24, max 720) as failed.
func (a *App) handleAdminOrderCancelStale(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		http.Redirect(w, r, "/admin/orders", http.StatusSeeOther)
		return
	}
	if err := r.ParseForm(); err != nil {
		http.Error(w, "form", http.StatusBadRequest)
		return
	}
	hours, _ := strconv.Atoi(r.PostForm.Get("hours"))
	if hours <= 0 {
		hours = 24
	} else if hours > 720 {
		hours = 720
	}
	n, err := a.DB.CancelStalePendingOrders(r.Context(), time.Duration(hours)*time.Hour)
	if err != nil {
		log.Printf("admin cancel-stale: %v", err)
		a.DB.Audit(r.Context(), "admin", "orders_cancel_stale_failed", "",
			"err="+err.Error()+" ip="+clientIP(r))
		http.Redirect(w, r, "/admin/orders?err=cancel_stale_failed", http.StatusSeeOther)
		return
	}
	a.DB.Audit(r.Context(), "admin", "orders_cancel_stale", "",
		fmt.Sprintf("count=%d hours=%d via=ui ip=%s", n, hours, clientIP(r)))
	http.Redirect(w, r,
		fmt.Sprintf("/admin/orders?ok=cancel_stale&count=%d&hours=%d", n, hours),
		http.StatusSeeOther)
}

// handleAdminMACNotes updates free-text support notes (up to 1000 bytes) on a MAC row.
func (a *App) handleAdminMACNotes(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		http.Redirect(w, r, "/admin/macs", http.StatusSeeOther)
		return
	}
	if err := r.ParseForm(); err != nil {
		http.Error(w, "form", http.StatusBadRequest)
		return
	}
	normalized, ok := models.NormalizeMAC(r.PostForm.Get("mac"))
	if !ok {
		http.Redirect(w, r, "/admin/macs?err=bad_mac", http.StatusSeeOther)
		return
	}
	notes := truncateStr(r.PostForm.Get("notes"), 1000)
	if err := a.DB.SetMACNotes(r.Context(), normalized, notes); err != nil {
		log.Printf("set mac notes %s: %v", normalized, err)
		http.Redirect(w, r, "/admin/macs/detail?mac="+normalized+"&err=internal", http.StatusSeeOther)
		return
	}
	a.DB.Audit(r.Context(), "admin", "mac_notes", normalized,
		"len="+strconv.Itoa(len(notes))+" ip="+clientIP(r))
	http.Redirect(w, r, "/admin/macs/detail?mac="+normalized+"&ok=notes", http.StatusSeeOther)
}

func (a *App) handleAdminResync(w http.ResponseWriter, r *http.Request) {
	ip := clientIP(r)
	if err := a.MACSvc.Resync(r.Context()); err != nil {
		log.Printf("admin resync: %v", err)
		a.DB.Audit(r.Context(), "admin", "firewall_resync_failed", "", "err="+err.Error()+" ip="+ip)
		http.Redirect(w, r, "/admin/macs?err=internal", http.StatusSeeOther)
		return
	}
	a.DB.Audit(r.Context(), "admin", "firewall_resync", "", "ip="+ip)
	http.Redirect(w, r, "/admin/macs?ok=1", http.StatusSeeOther)
}

// redirectBack returns the Referer path when under /admin/, falling back to /admin/macs.
func redirectBack(r *http.Request, qs string) string {
	target := "/admin/macs"
	if u, err := url.Parse(r.Referer()); err == nil {
		p := u.Path
		if strings.HasPrefix(p, "/admin/") && !strings.Contains(p, "..") {
			target = p
		}
	}
	if qs == "" {
		return target
	}
	return target + "?" + qs
}

func randomToken(n int) string {
	b := make([]byte, n)
	_, _ = rand.Read(b)
	return hex.EncodeToString(b)
}
