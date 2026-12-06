package server

import (
	"errors"
	"fmt"
	"log"
	"net/http"
	"strconv"
	"strings"
	"time"

	"router-billing/internal/db"
	"router-billing/internal/models"
	"router-billing/internal/notify"
	"router-billing/internal/voucher"
)

// handleAdminVouchers renders GET /admin/vouchers with visible-set counts and batch inventory.
func (a *App) handleAdminVouchers(w http.ResponseWriter, r *http.Request) {
	q := r.URL.Query()
	batch := q.Get("batch")
	list, err := a.DB.ListVouchers(r.Context(), batch, 500)
	if err != nil {
		http.Error(w, "db", http.StatusInternalServerError)
		return
	}
	var total, redeemed, revoked, expired int
	now := time.Now().UTC()
	for _, v := range list {
		total++
		switch voucherStatus(v, now) {
		case "revoked":
			revoked++
		case "redeemed":
			redeemed++
		case "expired":
			expired++
		}
	}
	batchStats, _ := a.DB.VoucherBatchStats(r.Context())

	a.render(w, "admin_vouchers.html", a.adminCtx(r, "vouchers", map[string]any{
		"Vouchers":   list,
		"Batch":      batch,
		"Counts":     map[string]int{"total": total, "redeemed": redeemed, "revoked": revoked, "expired": expired, "unused": total - redeemed - revoked - expired},
		"BatchStats": batchStats,
		"Query0":     queryFirstMap(q),
	}))
}

// handleAdminVouchersImport imports comma-separated voucher lines (`code,days[,label[,batch[,expires_at]]]`).
func (a *App) handleAdminVouchersImport(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		http.Redirect(w, r, "/admin/vouchers", http.StatusSeeOther)
		return
	}
	if err := r.ParseForm(); err != nil {
		http.Error(w, "form", http.StatusBadRequest)
		return
	}
	bulk := r.PostForm.Get("bulk")
	ip := clientIP(r)
	var added, failed int
	for _, raw := range strings.Split(bulk, "\n") {
		line := strings.TrimSpace(raw)
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		parts := strings.Split(line, ",")
		code := voucher.Canon(parts[0])
		if len(code) < 6 {
			failed++
			continue
		}
		days := 30
		if len(parts) >= 2 {
			if n, err := strconv.Atoi(strings.TrimSpace(parts[1])); err == nil && n > 0 {
				days = n
			}
		}
		label := ""
		if len(parts) >= 3 {
			label = strings.TrimSpace(parts[2])
		}
		batch := ""
		if len(parts) >= 4 {
			batch = strings.TrimSpace(parts[3])
		}
		var expires *time.Time
		if len(parts) >= 5 {
			if t, err := time.Parse(time.RFC3339, strings.TrimSpace(parts[4])); err == nil {
				expires = &t
			}
		}
		if _, err := a.DB.CreateVoucher(r.Context(), code, days, label, batch, expires); err != nil {
			log.Printf("voucher import %s: %v", code, err)
			failed++
			continue
		}
		a.DB.Audit(r.Context(), "admin", "voucher_imported", code,
			"days="+strconv.Itoa(days)+" batch="+batch+" ip="+ip)
		added++
	}
	http.Redirect(w, r, fmt.Sprintf("/admin/vouchers?ok=import&added=%d&failed=%d", added, failed), http.StatusSeeOther)
}

func (a *App) handleAdminVouchersGenerate(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		http.Redirect(w, r, "/admin/vouchers", http.StatusSeeOther)
		return
	}
	if err := r.ParseForm(); err != nil {
		http.Error(w, "form", http.StatusBadRequest)
		return
	}
	count, _ := strconv.Atoi(r.PostForm.Get("count"))
	days, _ := strconv.Atoi(r.PostForm.Get("days"))
	expiresDays, _ := strconv.Atoi(r.PostForm.Get("expires_days"))
	batch := strings.TrimSpace(r.PostForm.Get("batch"))
	label := strings.TrimSpace(r.PostForm.Get("label"))

	if count <= 0 || count > 1000 || days <= 0 {
		http.Redirect(w, r, "/admin/vouchers?err=invalid_days", http.StatusSeeOther)
		return
	}
	batch, created, _ := a.generateVoucherBatch(r.Context(), count, days, label, batch, expiresDays, false)
	a.DB.Audit(r.Context(), "admin", "voucher_batch", batch,
		fmt.Sprintf("count=%d days=%d", created, days))
	http.Redirect(w, r, "/admin/vouchers?batch="+batch+"&ok=1", http.StatusSeeOther)
}

func (a *App) handleAdminVouchersRevoke(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		http.Redirect(w, r, "/admin/vouchers", http.StatusSeeOther)
		return
	}
	if err := r.ParseForm(); err != nil {
		http.Error(w, "form", http.StatusBadRequest)
		return
	}
	code := voucher.Canon(r.PostForm.Get("code"))
	if err := a.DB.RevokeVoucher(r.Context(), code); err != nil {
		log.Printf("revoke voucher: %v", err)
	}
	a.DB.Audit(r.Context(), "admin", "voucher_revoke", code, "")
	http.Redirect(w, r, redirectBack(r, "ok=1"), http.StatusSeeOther)
}

// handleAdminVoucherBatchRevoke revokes all unredeemed vouchers in a batch.
func (a *App) handleAdminVoucherBatchRevoke(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		http.Redirect(w, r, "/admin/vouchers", http.StatusSeeOther)
		return
	}
	if err := r.ParseForm(); err != nil {
		http.Error(w, "form", http.StatusBadRequest)
		return
	}
	batch := strings.TrimSpace(r.PostForm.Get("batch"))
	if batch == "(no batch)" {
		batch = ""
	}
	n, err := a.DB.RevokeVoucherBatch(r.Context(), batch)
	if err != nil {
		log.Printf("revoke voucher batch %q: %v", batch, err)
		http.Redirect(w, r, "/admin/vouchers?err=db", http.StatusSeeOther)
		return
	}
	displayBatch := batch
	if displayBatch == "" {
		displayBatch = "(no batch)"
	}
	a.DB.Audit(r.Context(), "admin", "voucher_batch_revoke", displayBatch,
		fmt.Sprintf("count=%d ip=%s", n, clientIP(r)))
	http.Redirect(w, r,
		fmt.Sprintf("/admin/vouchers?ok=batch_revoke&revoked=%d&batch=%s", n, displayBatch),
		http.StatusSeeOther)
}

// handleAdminVouchersExport streams vouchers as CSV with optional batch and status filters.
func (a *App) handleAdminVouchersExport(w http.ResponseWriter, r *http.Request) {
	q := r.URL.Query()
	batch := q.Get("batch")
	wantStatus := strings.TrimSpace(q.Get("status"))
	list, err := a.DB.ListVouchers(r.Context(), batch, 1000)
	if err != nil {
		http.Error(w, "db", http.StatusInternalServerError)
		return
	}
	stamp := time.Now().Format("20060102-150405")
	suffix := batch
	if wantStatus != "" {
		suffix = batch + "-" + wantStatus
	}
	cw := startCSV(w, fmt.Sprintf("vouchers-%s-%s.csv", suffix, stamp),
		[]string{"code_pretty", "code", "days", "batch", "expires_at", "status", "redeemed_by_mac", "created_at"})
	defer cw.Flush()
	now := time.Now().UTC()
	for _, v := range list {
		status := voucherStatus(v, now)
		if wantStatus != "" && status != wantStatus {
			continue
		}
		expires := ""
		if v.ExpiresAt != nil {
			expires = v.ExpiresAt.Format(time.RFC3339)
		}
		_ = cw.Write([]string{
			voucher.Pretty(v.Code),
			v.Code,
			strconv.Itoa(v.Days),
			v.Batch,
			expires,
			status,
			v.RedeemedByMac,
			v.CreatedAt.Format(time.RFC3339),
		})
	}
}

// handleRedeemPage renders GET /redeem for voucher redemption.
func (a *App) handleRedeemPage(w http.ResponseWriter, r *http.Request) {
	q := r.URL.Query()
	a.render(w, "redeem.html", map[string]any{
		"Code":      q.Get("code"),
		"MAC":       a.detectMAC(r),
		"LoggedIn":  a.currentUserID(r) != 0,
		"OK":        q.Get("ok"),
		"Err":       q.Get("err"),
		"Days":      q.Get("days"),
		"ExpiresAt": q.Get("expires_at"),
		"Version":   a.Version,
	})
}

// handleRedeem processes POST /redeem {code, mac?}.
func (a *App) handleRedeem(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		http.Redirect(w, r, "/redeem", http.StatusSeeOther)
		return
	}
	if a.redeemLimiter != nil && !a.redeemLimiter.allow(clientIP(r)) {
		http.Redirect(w, r, "/redeem?err="+httpEsc("尝试过于频繁，请 10 分钟后再试"), http.StatusSeeOther)
		return
	}
	if err := r.ParseForm(); err != nil {
		http.Error(w, "form", http.StatusBadRequest)
		return
	}
	codeRaw := r.PostForm.Get("code")
	code := voucher.Canon(codeRaw)
	if err := voucher.Validate(code); err != nil {
		http.Redirect(w, r, "/redeem?code="+codeRaw+"&err="+httpEsc(err.Error()), http.StatusSeeOther)
		return
	}
	macInput := r.PostForm.Get("mac")
	if macInput == "" {
		macInput = a.detectMAC(r)
	}
	mac, ok := models.NormalizeMAC(macInput)
	if !ok {
		http.Redirect(w, r, "/redeem?code="+codeRaw+"&err="+httpEsc("无法识别 MAC，请填写"), http.StatusSeeOther)
		return
	}

	var userID *int64
	if uid := a.currentUserID(r); uid != 0 {
		userID = &uid
	}

	v, err := a.DB.RedeemVoucher(r.Context(), code, mac, userID)
	if err != nil {
		http.Redirect(w, r, "/redeem?code="+codeRaw+"&err="+httpEsc(redeemErrLabel(err)), http.StatusSeeOther)
		return
	}
	m, err := a.MACSvc.Extend(r.Context(), mac, "voucher:"+v.Batch, v.Days, userID)
	if err != nil {
		log.Printf("redeem extend %s: %v", mac, err)
		http.Redirect(w, r, "/redeem?code="+codeRaw+"&err=授权失败请联系管理员", http.StatusSeeOther)
		return
	}
	actor := "user-anon"
	uid := int64(0)
	if userID != nil {
		uid = *userID
		actor = "user:" + strconv.FormatInt(uid, 10)
	}
	a.DB.Audit(r.Context(), actor, "redeem", mac, "voucher="+code)
	a.Notifier.Send(notify.Event{
		Type:    "redeem",
		Actor:   actor,
		MAC:     mac,
		UserID:  uid,
		Days:    v.Days,
		Voucher: code,
	})

	http.Redirect(w, r, "/redeem?ok=1&days="+strconv.Itoa(v.Days)+"&expires_at="+m.ExpiresAt.Format("2006-01-02"), http.StatusSeeOther)
}

func redeemErrLabel(err error) string {
	switch {
	case errors.Is(err, db.ErrVoucherNotFound):
		return "充值码不存在或已被作废"
	case errors.Is(err, db.ErrVoucherUsed):
		return "该充值码已被使用"
	case errors.Is(err, db.ErrVoucherRevoked):
		return "该充值码已作废"
	case errors.Is(err, db.ErrVoucherExpired):
		return "该充值码已过期"
	default:
		return err.Error()
	}
}

// httpEsc escapes reserved ASCII query delimiters while passing UTF-8 runes through
// for net/http.Redirect's standard URL serializer.
func httpEsc(s string) string {
	var b strings.Builder
	b.Grow(len(s))
	for _, r := range s {
		switch r {
		case '&', '?', '#', '=', '+', '%', ' ':
			b.WriteByte('%')
			b.WriteByte(hexUpper[byte(r)>>4])
			b.WriteByte(hexUpper[byte(r)&0x0f])
		default:
			b.WriteRune(r)
		}
	}
	return b.String()
}
