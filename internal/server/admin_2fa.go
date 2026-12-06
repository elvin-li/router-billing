package server

import (
	"log"
	"net/http"
	"time"

	"router-billing/internal/totp"
)

// Per-pending-token TOTP attempt counter; invalidates the pending session after 5 wrong codes.
var twoFAAttempts = newAttemptTracker(6 * time.Minute)

// handleAdminLogin2FA serves GET/POST /admin/login/2fa gated by rb_admin_pending.
func (a *App) handleAdminLogin2FA(w http.ResponseWriter, r *http.Request) {
	ptok := cookieValue(r, adminPendingCookie)
	if ptok == "" {
		http.Redirect(w, r, "/admin/login?err=2fa_expired", http.StatusSeeOther)
		return
	}
	sess, err := a.DB.GetSession(r.Context(), ptok)
	if err != nil || sess == nil || sess.Kind != "pending_2fa" {
		http.Redirect(w, r, "/admin/login?err=2fa_expired", http.StatusSeeOther)
		return
	}
	username := sess.Subject

	if r.Method == http.MethodGet {
		a.render(w, "admin_2fa.html", map[string]any{
			"Error":    "",
			"Username": username,
		})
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

	ip := clientIP(r)
	if twoFAAttempts.next(ptok) > 5 {
		_ = a.DB.DeleteSession(r.Context(), ptok)
		twoFAAttempts.reset(ptok)
		a.DB.Audit(r.Context(), "admin-attempt:"+username, "2fa_locked", "", "attempts>5 ip="+ip)
		http.Redirect(w, r, "/admin/login?err=2fa_locked", http.StatusSeeOther)
		return
	}

	admin := a.Cfg.LookupAdmin(username)
	if admin == nil || admin.TOTPSecret == "" {
		http.Redirect(w, r, "/admin/login?err=2fa_misconfigured", http.StatusSeeOther)
		return
	}

	code := extractDigits(r.PostForm.Get("code"))
	if !totp.Verify(admin.TOTPSecret, code, time.Now()) {
		a.DB.Audit(r.Context(), "admin-attempt:"+username, "2fa_failed", "", "ip="+ip)
		a.render(w, "admin_2fa.html", map[string]any{
			"Error":    "验证码错误，请再试一次",
			"Username": username,
		})
		return
	}

	if err := a.DB.DeleteSession(r.Context(), ptok); err != nil {
		log.Printf("delete pending session: %v", err)
	}
	twoFAAttempts.reset(ptok)
	a.DB.Audit(r.Context(), "admin:"+username, "2fa_ok", "", "ip="+ip)
	a.issueAdminSession(w, r, username)
}
