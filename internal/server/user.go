package server

import (
	"context"
	"encoding/json"
	"log"
	"net"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"sync"
	"time"

	"router-billing/internal/db"
	"router-billing/internal/models"
)

const (
	userCookieName    = "rb_user"
	userPendingCookie = "rb_user_pending"
	userTrustedCookie = "rb_user_trusted"
	userPending2FATTL = 5 * time.Minute
	userTrustedTTL    = 30 * 24 * time.Hour
)

// userCtx assembles common template data for user-facing pages.
func (a *App) userCtx(r *http.Request, page string, extra map[string]any) map[string]any {
	q := r.URL.Query()
	out := map[string]any{
		"Version":   a.Version,
		"Page":      page,
		"OK":        q.Get("ok"),
		"Err":       userErrLabel(q.Get("err")),
		"CSRFToken": csrfToken(r),
	}
	for k, v := range extra {
		out[k] = v
	}
	return out
}

func userErrLabel(code string) string {
	switch code {
	case "":
		return ""
	case "bad_phone":
		return "手机号格式不正确（11 位，1[3-9] 开头）"
	case "bad_password":
		return "密码至少 6 位，不超过 72 位"
	case "phone_exists":
		return "该手机号已注册，请直接登录"
	case "bad_credentials":
		return "手机号或密码错误"
	case "rate_limited":
		return "请求过于频繁，请稍候再试"
	case "suspended":
		return "账号已停用，请联系管理员"
	case "sms_unavailable":
		return "短信功能未启用，无法重置密码，请联系管理员"
	case "sms_failed":
		return "短信发送失败，请稍候重试"
	case "bad_code":
		return "验证码错误"
	case "expired":
		return "验证码已过期，请重新申请"
	case "too_many_attempts":
		return "验证次数过多，请重新申请验证码"
	case "password_reset", "2fa_disabled", "signed_out_others":
		return ""
	case "2fa_expired":
		return "二步验证会话已过期，请重新登录"
	case "2fa_failed":
		return "验证码错误，请重试"
	case "2fa_locked":
		return "验证失败次数过多，请重新登录"
	case "2fa_required":
		return "请输入二步验证码"
	case "2fa_already_on":
		return "二步验证已开启，无需重复开启"
	case "2fa_not_enrolled":
		return "尚未开启二步验证"
	case "no_mac":
		return "未检测到本设备 MAC，请连接到收费 SSID 后重试"
	case "replace_failed":
		return "替换失败：可能 MAC 不属于你 / 已过期 / 目标 MAC 已被使用"
	case "internal":
		return "内部错误，请重试"
	default:
		return code
	}
}

func (a *App) requireUser(h http.HandlerFunc) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		user := a.currentUser(r)
		if user == nil {
			http.Redirect(w, r, "/user/login?next="+r.URL.RequestURI(), http.StatusSeeOther)
			return
		}
		if !verifyCSRF(r) {
			http.Error(w, "CSRF token invalid — please refresh the page and retry", http.StatusForbidden)
			return
		}
		ctx := context.WithValue(r.Context(), authedUserCtxKey, user)
		h(w, r.WithContext(ctx))
	}
}

// currentUser returns the authenticated non-suspended user, caching it in request context when wrapped by requireUser.
func (a *App) currentUser(r *http.Request) *models.User {
	if u, ok := r.Context().Value(authedUserCtxKey).(*models.User); ok && u != nil {
		return u
	}
	tok := cookieValue(r, userCookieName)
	if tok == "" {
		return nil
	}
	sess, err := a.DB.GetSession(r.Context(), tok)
	if err != nil || sess == nil || sess.Kind != "user" || sess.UserID == nil {
		return nil
	}
	u, err := a.DB.GetUser(r.Context(), *sess.UserID)
	if err != nil || u == nil || u.Suspended {
		return nil
	}
	return u
}

func (a *App) currentUserID(r *http.Request) int64 {
	if u := a.currentUser(r); u != nil {
		return u.ID
	}
	return 0
}

func (a *App) handleUserLogin(w http.ResponseWriter, r *http.Request) {
	if r.Method == http.MethodGet {
		a.render(w, "user_login.html", a.userCtx(r, "login", map[string]any{
			"Next":         r.URL.Query().Get("next"),
			"SMSAvailable": a.smsAvailable(),
		}))
		return
	}
	if r.Method != http.MethodPost {
		http.Error(w, "method", http.StatusMethodNotAllowed)
		return
	}
	ip := clientIP(r)
	if !a.loginLimiter.allow(ip) {
		http.Redirect(w, r, "/user/login?err=rate_limited", http.StatusSeeOther)
		return
	}
	if err := r.ParseForm(); err != nil {
		http.Error(w, "form", http.StatusBadRequest)
		return
	}
	phone := strings.TrimSpace(r.PostForm.Get("phone"))
	password := r.PostForm.Get("password")
	if !models.ValidPhone(phone) {
		http.Redirect(w, r, "/user/login?err=bad_phone", http.StatusSeeOther)
		return
	}
	if !a.loginByPhoneLimit.allow(phone) {
		http.Redirect(w, r, "/user/login?err=rate_limited", http.StatusSeeOther)
		return
	}
	user, err := a.DB.GetUserByPhone(r.Context(), phone)
	if err != nil {
		log.Printf("user lookup: %v", err)
		http.Redirect(w, r, "/user/login?err=internal", http.StatusSeeOther)
		return
	}
	if user == nil || !bcryptMatch(user.PasswordHash, password) {
		a.DB.Audit(r.Context(), "user:"+phone, "login_failed", "", ip)
		http.Redirect(w, r, "/user/login?err=bad_credentials", http.StatusSeeOther)
		return
	}
	if user.Suspended {
		a.DB.Audit(r.Context(), "user:"+phone, "login_suspended", "", ip)
		http.Redirect(w, r, "/user/login?err=suspended", http.StatusSeeOther)
		return
	}

	next := r.PostForm.Get("next")
	if !strings.HasPrefix(next, "/") {
		next = "/user/me"
	}

	if user.TOTPSecret != "" {
		if a.consumeTrustedDeviceCookie(w, r, user.ID) {
			a.startUserSession(w, r, user)
			a.DB.Audit(r.Context(), "user:"+user.Phone, "login", "", "via=trusted_device ip="+ip)
			http.Redirect(w, r, next, http.StatusSeeOther)
			return
		}
		ptok := randomToken(32)
		if err := a.DB.CreateSession(r.Context(), ptok, "user_pending_2fa", user.Phone, &user.ID, userPending2FATTL); err != nil {
			log.Printf("create user pending 2fa session: %v", err)
			http.Redirect(w, r, "/user/login?err=internal", http.StatusSeeOther)
			return
		}
		setCookie(w, r, userPendingCookie, ptok, "/user", int(userPending2FATTL.Seconds()), true)
		http.Redirect(w, r, "/user/login/2fa?next="+url.QueryEscape(next), http.StatusSeeOther)
		return
	}

	a.startUserSession(w, r, user)
	a.DB.Audit(r.Context(), "user:"+user.Phone, "login", "", ip)
	http.Redirect(w, r, next, http.StatusSeeOther)
}

func (a *App) passwordValidatorFor() func(string) bool {
	if a.Cfg.Security.PasswordStrengthStrict() {
		return models.ValidPasswordStrong
	}
	return models.ValidPassword
}

func (a *App) handleUserRegister(w http.ResponseWriter, r *http.Request) {
	if r.Method == http.MethodGet {
		a.render(w, "user_register.html", a.userCtx(r, "register", nil))
		return
	}
	if r.Method != http.MethodPost {
		http.Error(w, "method", http.StatusMethodNotAllowed)
		return
	}
	ip := clientIP(r)
	if !a.registerLimiter.allow(ip) {
		http.Redirect(w, r, "/user/register?err=rate_limited", http.StatusSeeOther)
		return
	}
	if err := r.ParseForm(); err != nil {
		http.Error(w, "form", http.StatusBadRequest)
		return
	}
	phone := strings.TrimSpace(r.PostForm.Get("phone"))
	password := r.PostForm.Get("password")
	if !models.ValidPhone(phone) {
		http.Redirect(w, r, "/user/register?err=bad_phone", http.StatusSeeOther)
		return
	}
	if !a.passwordValidatorFor()(password) {
		http.Redirect(w, r, "/user/register?err=bad_password", http.StatusSeeOther)
		return
	}
	if existing, _ := a.DB.GetUserByPhone(r.Context(), phone); existing != nil {
		http.Redirect(w, r, "/user/register?err=phone_exists", http.StatusSeeOther)
		return
	}
	hash, err := bcryptHash(password)
	if err != nil {
		http.Redirect(w, r, "/user/register?err=internal", http.StatusSeeOther)
		return
	}
	user, err := a.DB.CreateUser(r.Context(), phone, hash)
	if err != nil {
		log.Printf("create user %s: %v", phone, err)
		http.Redirect(w, r, "/user/register?err=internal", http.StatusSeeOther)
		return
	}
	a.startUserSession(w, r, user)
	a.DB.Audit(r.Context(), "user:"+phone, "register", "", ip)
	http.Redirect(w, r, "/user/me?ok=registered", http.StatusSeeOther)
}

func (a *App) startUserSession(w http.ResponseWriter, r *http.Request, u *models.User) {
	ttl := a.Cfg.Security.UserSessionTTL()
	token := randomToken(32)
	uid := u.ID
	if err := a.DB.CreateSession(r.Context(), token, "user", u.Phone, &uid, ttl); err != nil {
		log.Printf("create user session: %v", err)
		return
	}
	setCookie(w, r, userCookieName, token, "/", int(ttl.Seconds()), true)
}

func (a *App) handleUserLogout(w http.ResponseWriter, r *http.Request) {
	if tok := cookieValue(r, userCookieName); tok != "" {
		_ = a.DB.DeleteSession(r.Context(), tok)
	}
	clearCookie(w, r, userCookieName, "/")
	http.Redirect(w, r, "/portal", http.StatusSeeOther)
}

// handleUserMe renders GET /user/me with devices, orders, sessions, and recent audit activity.
func (a *App) handleUserMe(w http.ResponseWriter, r *http.Request) {
	user := a.currentUser(r)
	if user == nil {
		http.Redirect(w, r, "/user/login", http.StatusSeeOther)
		return
	}
	uid := user.ID
	macs, _ := a.DB.ListMACsForUser(r.Context(), uid)
	orders, _ := a.DB.ListOrdersForUser(r.Context(), uid, 20)

	deviceMAC := a.detectMAC(r)
	deviceKnown := false
	for _, m := range macs {
		if m.Mac == deviceMAC {
			deviceKnown = true
			break
		}
	}

	activity, _ := a.DB.SearchAudit(r.Context(), db.AuditFilter{
		Actor: ":" + user.Phone,
		Limit: 10,
	})
	sessionCount, _ := a.DB.CountUserSessions(r.Context(), uid)

	a.render(w, "user_me.html", a.userCtx(r, "me", map[string]any{
		"User":           user,
		"MACs":           macs,
		"Orders":         orders,
		"DeviceMAC":      deviceMAC,
		"DeviceKnown":    deviceKnown,
		"Plans":          a.planViews(r.Context()),
		"WeChatOn":       a.WeChat != nil,
		"AlipayOn":       a.Alipay != nil,
		"Activity":       formatActivity(activity),
		"SessionCount":   sessionCount,
		"HasOtherActive": sessionCount > 1,
	}))
}

type activityView struct {
	When   string
	Label  string
	IP     string
	Detail string
}

func formatActivity(entries []db.AuditEntry) []activityView {
	out := make([]activityView, 0, len(entries))
	for _, e := range entries {
		out = append(out, activityView{
			When:   e.At.Format("01-02 15:04"),
			Label:  activityLabel(e.Action),
			IP:     extractIPFromDetail(e.Detail),
			Detail: e.Detail,
		})
	}
	return out
}

func activityLabel(a string) string {
	switch a {
	case "login":
		return "登录"
	case "login_failed":
		return "登录失败（密码错误）"
	case "login_suspended":
		return "登录失败（账号已停用）"
	case "register":
		return "注册"
	case "password_change":
		return "修改密码"
	case "password_reset":
		return "密码已通过短信重置"
	case "password_reset_request":
		return "申请密码重置短信"
	case "password_reset_failed":
		return "密码重置验证码错误"
	case "2fa_failed":
		return "二步验证失败"
	case "2fa_locked":
		return "二步验证锁定（过多失败）"
	case "2fa_enroll_begin":
		return "开始绑定二步验证"
	case "2fa_enroll_failed":
		return "绑定二步验证失败"
	case "2fa_enrolled":
		return "已绑定二步验证"
	case "2fa_disabled":
		return "已关闭二步验证"
	case "2fa_disable_failed":
		return "关闭二步验证失败"
	case "2fa_backup_codes_issued":
		return "生成 10 个备用码"
	case "2fa_backup_codes_regenerated":
		return "重新生成备用码"
	case "2fa_trusted_device_issued":
		return "添加受信任设备"
	case "2fa_trusted_device_revoked":
		return "移除受信任设备"
	case "2fa_trusted_devices_revoked_all":
		return "移除所有受信任设备"
	case "replace":
		return "替换 MAC"
	case "claim":
		return "认领 MAC"
	case "label":
		return "修改 MAC 标签"
	default:
		return a
	}
}

func extractIPFromDetail(detail string) string {
	const key = "ip="
	idx := strings.Index(detail, key)
	if idx < 0 {
		return ""
	}
	rest := detail[idx+len(key):]
	for i, r := range rest {
		if r == ' ' || r == '\t' || r == ',' {
			return rest[:i]
		}
	}
	return rest
}

// handleUserReplaceMAC replaces an owned active MAC with new_mac (or the caller's detected MAC).
func (a *App) handleUserReplaceMAC(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		http.Redirect(w, r, "/user/me", http.StatusSeeOther)
		return
	}
	user := a.currentUser(r)
	if user == nil {
		http.Redirect(w, r, "/user/login", http.StatusSeeOther)
		return
	}
	if err := r.ParseForm(); err != nil {
		http.Error(w, "form", http.StatusBadRequest)
		return
	}
	oldMac, ok := models.NormalizeMAC(r.PostForm.Get("old_mac"))
	if !ok {
		http.Redirect(w, r, "/user/me?err=replace_failed", http.StatusSeeOther)
		return
	}
	newRaw := r.PostForm.Get("new_mac")
	if newRaw == "" {
		newRaw = a.detectMAC(r)
	}
	newMac, ok := models.NormalizeMAC(newRaw)
	if !ok {
		http.Redirect(w, r, "/user/me?err=no_mac", http.StatusSeeOther)
		return
	}
	if oldMac == newMac {
		http.Redirect(w, r, "/user/me?ok=nochange", http.StatusSeeOther)
		return
	}
	if _, err := a.MACSvc.Replace(r.Context(), user.ID, oldMac, newMac, ""); err != nil {
		log.Printf("user replace %s->%s for %d: %v", oldMac, newMac, user.ID, err)
		http.Redirect(w, r, "/user/me?err=replace_failed", http.StatusSeeOther)
		return
	}
	a.DB.Audit(r.Context(), "user:"+user.Phone, "replace", newMac, "from="+oldMac)
	http.Redirect(w, r, "/user/me?ok=replaced", http.StatusSeeOther)
}

// handleUserClaimMAC binds the caller's currently active unowned MAC to their user account.
func (a *App) handleUserClaimMAC(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		http.Redirect(w, r, "/user/me", http.StatusSeeOther)
		return
	}
	user := a.currentUser(r)
	if user == nil {
		http.Redirect(w, r, "/user/login", http.StatusSeeOther)
		return
	}
	mac := a.detectMAC(r)
	if mac == "" {
		http.Redirect(w, r, "/user/me?err=no_mac", http.StatusSeeOther)
		return
	}
	existing, _ := a.DB.GetMAC(r.Context(), mac)
	if existing == nil || existing.Status != models.MACActive || existing.ExpiresAt.Before(time.Now()) {
		http.Redirect(w, r, "/portal?mac="+mac, http.StatusSeeOther)
		return
	}
	uid := user.ID
	if existing.UserID != nil && *existing.UserID != uid {
		http.Redirect(w, r, "/user/me?err=replace_failed", http.StatusSeeOther)
		return
	}
	if _, err := a.DB.UpsertMAC(r.Context(), mac, "", 0, &uid); err != nil {
		http.Redirect(w, r, "/user/me?err=internal", http.StatusSeeOther)
		return
	}
	a.DB.Audit(r.Context(), "user:"+user.Phone, "claim", mac, "")
	http.Redirect(w, r, "/user/me?ok=claimed", http.StatusSeeOther)
}

// handleUserLabelMAC updates the display label on a MAC owned by the authenticated user.
func (a *App) handleUserLabelMAC(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		http.Redirect(w, r, "/user/me", http.StatusSeeOther)
		return
	}
	user := a.currentUser(r)
	if user == nil {
		http.Redirect(w, r, "/user/login", http.StatusSeeOther)
		return
	}
	if err := r.ParseForm(); err != nil {
		http.Error(w, "form", http.StatusBadRequest)
		return
	}
	mac, ok := models.NormalizeMAC(r.PostForm.Get("mac"))
	if !ok {
		http.Redirect(w, r, "/user/me?err=replace_failed", http.StatusSeeOther)
		return
	}
	label := truncateStr(r.PostForm.Get("label"), 60)
	existing, _ := a.DB.GetMAC(r.Context(), mac)
	if existing == nil || existing.UserID == nil || *existing.UserID != user.ID {
		http.Redirect(w, r, "/user/me?err=replace_failed", http.StatusSeeOther)
		return
	}
	if err := a.DB.SetMACLabel(r.Context(), mac, label); err != nil {
		log.Printf("user label %s: %v", mac, err)
		http.Redirect(w, r, "/user/me?err=internal", http.StatusSeeOther)
		return
	}
	a.DB.Audit(r.Context(), "user:"+user.Phone, "label", mac, label)
	http.Redirect(w, r, "/user/me?ok=label", http.StatusSeeOther)
}

// handleUserNotificationPrefs updates the user's SMS expiry-reminder preference.
func (a *App) handleUserNotificationPrefs(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		http.Redirect(w, r, "/user/me", http.StatusSeeOther)
		return
	}
	user := a.currentUser(r)
	if user == nil {
		http.Redirect(w, r, "/user/login", http.StatusSeeOther)
		return
	}
	if err := r.ParseForm(); err != nil {
		http.Error(w, "form", http.StatusBadRequest)
		return
	}
	val := r.PostForm.Get("notify_expiry")
	on := val == "on" || val == "1"
	if err := a.DB.SetUserNotifyExpiry(r.Context(), user.ID, on); err != nil {
		log.Printf("user notify-expiry %d: %v", user.ID, err)
		http.Redirect(w, r, "/user/me?err=internal", http.StatusSeeOther)
		return
	}
	action := "notify_expiry_off"
	if on {
		action = "notify_expiry_on"
	}
	a.DB.Audit(r.Context(), "user:"+user.Phone, action, "", "ip="+clientIP(r))
	http.Redirect(w, r, "/user/me?ok=prefs", http.StatusSeeOther)
}

// handleUserAccountExport streams a JSON archive of the authenticated user's profile, MACs, orders, and activity.
func (a *App) handleUserAccountExport(w http.ResponseWriter, r *http.Request) {
	user := a.currentUser(r)
	if user == nil {
		http.Redirect(w, r, "/user/login", http.StatusSeeOther)
		return
	}
	uid := user.ID
	macs, _ := a.DB.ListMACsForUser(r.Context(), uid)
	orders, _ := a.DB.ListOrdersForUser(r.Context(), uid, 500)
	activity, _ := a.DB.SearchAudit(r.Context(), db.AuditFilter{
		Actor: ":" + user.Phone,
		Limit: 100,
	})

	type activityEntry struct {
		At     time.Time `json:"at"`
		Action string    `json:"action"`
		Target string    `json:"target,omitempty"`
		Detail string    `json:"detail,omitempty"`
	}
	actOut := make([]activityEntry, 0, len(activity))
	for _, e := range activity {
		actOut = append(actOut, activityEntry{
			At: e.At, Action: e.Action, Target: e.Target, Detail: e.Detail,
		})
	}

	export := map[string]any{
		"export_format_version": 1,
		"exported_at":           time.Now().UTC(),
		"account": map[string]any{
			"id":           user.ID,
			"phone":        user.Phone,
			"suspended":    user.Suspended,
			"totp_enabled": user.TOTPSecret != "",
			"created_at":   user.CreatedAt,
			"updated_at":   user.UpdatedAt,
		},
		"macs":     macs,
		"orders":   orders,
		"activity": actOut,
	}

	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.Header().Set("Content-Disposition", `attachment; filename="router-billing-data-`+user.Phone+`.json"`)
	enc := json.NewEncoder(w)
	enc.SetIndent("", "  ")
	if err := enc.Encode(export); err != nil {
		log.Printf("user account export %d: %v", uid, err)
	}
	a.DB.Audit(r.Context(), "user:"+user.Phone, "account_export", "", "ip="+clientIP(r))
}

// handleUserAccountDelete deletes the authenticated user's account after verifying their current password.
func (a *App) handleUserAccountDelete(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		http.Redirect(w, r, "/user/me", http.StatusSeeOther)
		return
	}
	user := a.currentUser(r)
	if user == nil {
		http.Redirect(w, r, "/user/login", http.StatusSeeOther)
		return
	}
	if err := r.ParseForm(); err != nil {
		http.Error(w, "form", http.StatusBadRequest)
		return
	}
	if !bcryptMatch(user.PasswordHash, r.PostForm.Get("password")) {
		a.DB.Audit(r.Context(), "user:"+user.Phone, "account_delete_failed", "",
			"reason=bad_password ip="+clientIP(r))
		http.Redirect(w, r, "/user/me?err=bad_credentials", http.StatusSeeOther)
		return
	}
	if err := a.DB.DeleteUser(r.Context(), user.ID); err != nil {
		log.Printf("user self-delete %d: %v", user.ID, err)
		http.Redirect(w, r, "/user/me?err=internal", http.StatusSeeOther)
		return
	}
	a.DB.Audit(r.Context(), "user:"+user.Phone, "account_self_deleted", "",
		"ip="+clientIP(r))
	clearCookie(w, r, userCookieName, "/")
	clearCookie(w, r, userTrustedCookie, "/user")
	http.Redirect(w, r, "/portal?ok=account_deleted", http.StatusSeeOther)
}

// handleUserSignOutOthers revokes all sessions for the authenticated user except the current browser session.
func (a *App) handleUserSignOutOthers(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		http.Redirect(w, r, "/user/me", http.StatusSeeOther)
		return
	}
	user := a.currentUser(r)
	if user == nil {
		http.Redirect(w, r, "/user/login", http.StatusSeeOther)
		return
	}
	keep := cookieValue(r, userCookieName)
	n, err := a.DB.DeleteUserSessionsExcept(r.Context(), user.ID, keep)
	if err != nil {
		log.Printf("sign-out-others %d: %v", user.ID, err)
		http.Redirect(w, r, "/user/me?err=internal", http.StatusSeeOther)
		return
	}
	a.DB.Audit(r.Context(), "user:"+user.Phone, "sessions_revoked_others", "",
		"killed="+strconv.FormatInt(n, 10)+" ip="+clientIP(r))
	http.Redirect(w, r, "/user/me?ok=signed_out_others", http.StatusSeeOther)
}

// handleUserPassword changes the authenticated user's password after verifying old_password.
func (a *App) handleUserPassword(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		http.Redirect(w, r, "/user/me", http.StatusSeeOther)
		return
	}
	user := a.currentUser(r)
	if user == nil {
		http.Redirect(w, r, "/user/login", http.StatusSeeOther)
		return
	}
	if err := r.ParseForm(); err != nil {
		http.Error(w, "form", http.StatusBadRequest)
		return
	}
	old := r.PostForm.Get("old_password")
	newP := r.PostForm.Get("new_password")
	if !bcryptMatch(user.PasswordHash, old) {
		http.Redirect(w, r, "/user/me?err=bad_credentials", http.StatusSeeOther)
		return
	}
	if !a.passwordValidatorFor()(newP) {
		http.Redirect(w, r, "/user/me?err=bad_password", http.StatusSeeOther)
		return
	}
	hash, err := bcryptHash(newP)
	if err != nil {
		http.Redirect(w, r, "/user/me?err=internal", http.StatusSeeOther)
		return
	}
	if err := a.DB.UpdateUserPassword(r.Context(), user.ID, hash); err != nil {
		http.Redirect(w, r, "/user/me?err=internal", http.StatusSeeOther)
		return
	}
	a.DB.Audit(r.Context(), "user:"+user.Phone, "password_change", "", "")
	http.Redirect(w, r, "/user/me?ok=password", http.StatusSeeOther)
}

func clientIP(r *http.Request) string {
	if h := r.Header.Get("X-Forwarded-For"); h != "" {
		if head, _, ok := strings.Cut(h, ","); ok {
			return strings.TrimSpace(head)
		}
		return strings.TrimSpace(h)
	}
	host, _, err := net.SplitHostPort(r.RemoteAddr)
	if err != nil {
		return r.RemoteAddr
	}
	return host
}

const rateLimiterMaxKeys = 4096

// rateLimiter implements a bounded in-memory sliding-window counter storing UnixNano timestamps.
type rateLimiter struct {
	mu     sync.Mutex
	hits   map[string][]int64
	max    int
	window time.Duration
}

func newRateLimiter(max int, window time.Duration) *rateLimiter {
	return &rateLimiter{hits: make(map[string][]int64), max: max, window: window}
}

func (rl *rateLimiter) allow(key string) bool {
	if key == "" {
		return true
	}
	now := time.Now().UnixNano()
	cutoff := now - int64(rl.window)

	rl.mu.Lock()
	defer rl.mu.Unlock()

	h, exists := rl.hits[key]
	if !exists && len(rl.hits) >= rateLimiterMaxKeys {
		rl.sweepLocked(cutoff)
		if len(rl.hits) >= rateLimiterMaxKeys {
			for k := range rl.hits {
				delete(rl.hits, k)
				break
			}
		}
	}

	out := h[:0]
	for _, ts := range h {
		if ts > cutoff {
			out = append(out, ts)
		}
	}
	if len(out) >= rl.max {
		rl.hits[key] = out
		return false
	}
	rl.hits[key] = append(out, now)
	return true
}

func (rl *rateLimiter) sweep(now int64) {
	rl.mu.Lock()
	rl.sweepLocked(now - int64(rl.window))
	rl.mu.Unlock()
}

func (rl *rateLimiter) sweepLocked(cutoff int64) {
	for k, v := range rl.hits {
		if len(v) == 0 || v[len(v)-1] <= cutoff {
			delete(rl.hits, k)
		}
	}
}
