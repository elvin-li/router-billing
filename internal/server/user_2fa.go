package server

import (
	"log"
	"net/http"
	"strings"
	"time"

	"router-billing/internal/totp"
)

// User-side TOTP (RFC 6238) authentication, enrollment, and recovery flows,
// isolated from admin 2FA cookies via rb_user_pending.
const userPendingSessionKind = "user_pending_2fa"

var userTwoFAAttempts = newAttemptTracker(6 * time.Minute)

// handleUserLogin2FA serves GET/POST /user/login/2fa for pending second-factor verification.
func (a *App) handleUserLogin2FA(w http.ResponseWriter, r *http.Request) {
	ptok := cookieValue(r, userPendingCookie)
	if ptok == "" {
		http.Redirect(w, r, "/user/login?err=2fa_expired", http.StatusSeeOther)
		return
	}
	sess, err := a.DB.GetSession(r.Context(), ptok)
	if err != nil || sess == nil || sess.Kind != userPendingSessionKind || sess.UserID == nil {
		http.Redirect(w, r, "/user/login?err=2fa_expired", http.StatusSeeOther)
		return
	}
	user, err := a.DB.GetUser(r.Context(), *sess.UserID)
	if err != nil || user == nil || user.TOTPSecret == "" || user.Suspended {
		http.Redirect(w, r, "/user/login?err=2fa_expired", http.StatusSeeOther)
		return
	}
	next := r.URL.Query().Get("next")
	if next == "" {
		next = "/user/me"
	}

	if r.Method == http.MethodGet {
		a.render(w, "user_2fa_login.html", a.userCtx(r, "2fa", map[string]any{
			"Phone": user.Phone,
			"Next":  next,
		}))
		return
	}
	if r.Method != http.MethodPost {
		http.Error(w, "method", http.StatusMethodNotAllowed)
		return
	}
	if !verifyCSRF(r) {
		http.Error(w, "CSRF token invalid — please refresh the page and retry", http.StatusForbidden)
		return
	}
	if err := r.ParseForm(); err != nil {
		http.Error(w, "form", http.StatusBadRequest)
		return
	}

	ip := clientIP(r)
	if userTwoFAAttempts.next(ptok) > 5 {
		_ = a.DB.DeleteSession(r.Context(), ptok)
		userTwoFAAttempts.reset(ptok)
		a.DB.Audit(r.Context(), "user-attempt:"+user.Phone, "2fa_locked", "", "attempts>5 ip="+ip)
		http.Redirect(w, r, "/user/login?err=2fa_locked", http.StatusSeeOther)
		return
	}

	raw := r.PostForm.Get("code")
	totpCode := extractDigits(raw)
	via := "totp"
	ok := totp.Verify(user.TOTPSecret, totpCode, time.Now())
	if !ok && looksLikeBackupCode(raw) {
		used, err := a.verifyAndConsumeBackupCode(r.Context(), *sess.UserID, raw)
		if err != nil {
			log.Printf("backup-code verify %d: %v", *sess.UserID, err)
		}
		if used {
			ok = true
			via = "backup_code"
		}
	}
	if !ok {
		a.DB.Audit(r.Context(), "user-attempt:"+user.Phone, "2fa_failed", "", "ip="+ip)
		a.render(w, "user_2fa_login.html", a.userCtx(r, "2fa", map[string]any{
			"Phone": user.Phone,
			"Next":  next,
			"Err":   "验证码错误，请再试一次",
		}))
		return
	}

	if err := a.DB.DeleteSession(r.Context(), ptok); err != nil {
		log.Printf("delete user pending session: %v", err)
	}
	userTwoFAAttempts.reset(ptok)
	clearCookie(w, r, userPendingCookie, "/user")

	if r.PostForm.Get("trust_device") == "1" {
		if err := a.issueTrustedDeviceCookie(w, r, user.ID); err != nil {
			log.Printf("issue trusted device for %d: %v", user.ID, err)
		} else {
			a.DB.Audit(r.Context(), "user:"+user.Phone, "2fa_trusted_device_issued", "", "ip="+ip)
		}
	}

	a.startUserSession(w, r, user)
	a.DB.Audit(r.Context(), "user:"+user.Phone, "login", "", "via="+via+" ip="+ip)
	http.Redirect(w, r, next, http.StatusSeeOther)
}

// handleUser2FA renders GET /user/2fa with enrollment status, backup codes count, and trusted devices.
func (a *App) handleUser2FA(w http.ResponseWriter, r *http.Request) {
	user := a.currentUser(r)
	if user == nil {
		http.Redirect(w, r, "/user/login", http.StatusSeeOther)
		return
	}
	uid := user.ID
	var backupTotal, backupRemaining int
	type trustedDeviceRow struct {
		ID         int64
		Label      string
		LastSeen   string
		CreatedAt  string
		ExpiresAt  string
		IsCurrent  bool
		IsExpired  bool
		ExpiresInD int
	}
	var devices []trustedDeviceRow
	currentToken := cookieValue(r, userTrustedCookie)
	if user.TOTPSecret != "" {
		codes, _ := a.DB.ListBackupCodes(r.Context(), uid)
		backupTotal = len(codes)
		for _, c := range codes {
			if c.UsedAt == nil {
				backupRemaining++
			}
		}
		rows, _ := a.DB.ListTrustedDevices(r.Context(), uid)
		devices = make([]trustedDeviceRow, 0, len(rows))
		now := time.Now().UTC()
		for _, d := range rows {
			devices = append(devices, trustedDeviceRow{
				ID:         d.ID,
				Label:      d.Label,
				LastSeen:   formatRelativeTime(d.LastSeen),
				CreatedAt:  d.CreatedAt.Format("2006-01-02"),
				ExpiresAt:  d.ExpiresAt.Format("2006-01-02"),
				IsCurrent:  currentToken != "" && d.Token == currentToken,
				IsExpired:  d.ExpiresAt.Before(now),
				ExpiresInD: int(time.Until(d.ExpiresAt) / (24 * time.Hour)),
			})
		}
	}
	a.render(w, "user_2fa.html", a.userCtx(r, "2fa", map[string]any{
		"User":            user,
		"Enabled":         user.TOTPSecret != "",
		"HasPending":      user.TOTPPending != "",
		"PendingSecret":   user.TOTPPending,
		"PendingPretty":   prettySecret(user.TOTPPending),
		"OTPAuthURL":      "/user/2fa/qr",
		"BackupTotal":     backupTotal,
		"BackupRemaining": backupRemaining,
		"BackupLow":       backupRemaining > 0 && backupRemaining <= 3,
		"BackupEmpty":     user.TOTPSecret != "" && backupRemaining == 0,
		"TrustedDevices":  devices,
		"HasDevices":      len(devices) > 0,
	}))
}

// handleUser2FABegin generates a pending TOTP secret for enrollment (POST /user/2fa/begin).
func (a *App) handleUser2FABegin(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		http.Redirect(w, r, "/user/2fa", http.StatusSeeOther)
		return
	}
	user := a.currentUser(r)
	if user == nil {
		http.Redirect(w, r, "/user/login", http.StatusSeeOther)
		return
	}
	if user.TOTPSecret != "" {
		http.Redirect(w, r, "/user/2fa?err=2fa_already_on", http.StatusSeeOther)
		return
	}
	secret, err := totp.GenerateSecret()
	if err != nil {
		http.Redirect(w, r, "/user/2fa?err=internal", http.StatusSeeOther)
		return
	}
	if err := a.DB.SetUserTOTPPending(r.Context(), user.ID, secret); err != nil {
		log.Printf("set user totp pending %d: %v", user.ID, err)
		http.Redirect(w, r, "/user/2fa?err=internal", http.StatusSeeOther)
		return
	}
	a.DB.Audit(r.Context(), "user:"+user.Phone, "2fa_enroll_begin", "", "ip="+clientIP(r))
	http.Redirect(w, r, "/user/2fa", http.StatusSeeOther)
}

// handleUser2FAConfirm verifies the pending TOTP code, promotes enrollment, and issues backup codes.
func (a *App) handleUser2FAConfirm(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		http.Redirect(w, r, "/user/2fa", http.StatusSeeOther)
		return
	}
	user := a.currentUser(r)
	if user == nil {
		http.Redirect(w, r, "/user/login", http.StatusSeeOther)
		return
	}
	if user.TOTPPending == "" {
		http.Redirect(w, r, "/user/2fa?err=2fa_not_enrolled", http.StatusSeeOther)
		return
	}
	if err := r.ParseForm(); err != nil {
		http.Error(w, "form", http.StatusBadRequest)
		return
	}
	ip := clientIP(r)
	code := extractDigits(r.PostForm.Get("code"))
	if !totp.Verify(user.TOTPPending, code, time.Now()) {
		a.DB.Audit(r.Context(), "user:"+user.Phone, "2fa_enroll_failed", "", "ip="+ip)
		http.Redirect(w, r, "/user/2fa?err=2fa_failed", http.StatusSeeOther)
		return
	}
	uid := user.ID
	if err := a.DB.ConfirmUserTOTP(r.Context(), uid); err != nil {
		log.Printf("confirm user totp %d: %v", uid, err)
		http.Redirect(w, r, "/user/2fa?err=internal", http.StatusSeeOther)
		return
	}
	user, _ = a.DB.GetUser(r.Context(), uid)
	a.DB.Audit(r.Context(), "user:"+user.Phone, "2fa_enrolled", "", "ip="+ip)

	codes, err := a.generateAndStoreBackupCodes(r.Context(), uid)
	if err != nil {
		log.Printf("backup codes after enrollment %d: %v", uid, err)
		http.Redirect(w, r, "/user/2fa?ok=2fa_enabled&err=backup_codes_failed", http.StatusSeeOther)
		return
	}
	a.DB.Audit(r.Context(), "user:"+user.Phone, "2fa_backup_codes_issued", "", "count=10 ip="+ip)
	a.renderBackupCodesOnce(w, r, user, codes)
}

// handleUser2FADisable requires both current password and live TOTP code before clearing 2FA.
func (a *App) handleUser2FADisable(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		http.Redirect(w, r, "/user/2fa", http.StatusSeeOther)
		return
	}
	user := a.currentUser(r)
	if user == nil {
		http.Redirect(w, r, "/user/login", http.StatusSeeOther)
		return
	}
	if user.TOTPSecret == "" {
		http.Redirect(w, r, "/user/2fa?err=2fa_not_enrolled", http.StatusSeeOther)
		return
	}
	if err := r.ParseForm(); err != nil {
		http.Error(w, "form", http.StatusBadRequest)
		return
	}
	ip := clientIP(r)
	if !bcryptMatch(user.PasswordHash, r.PostForm.Get("password")) {
		a.DB.Audit(r.Context(), "user:"+user.Phone, "2fa_disable_failed", "", "reason=bad_password ip="+ip)
		http.Redirect(w, r, "/user/2fa?err=bad_credentials", http.StatusSeeOther)
		return
	}
	code := extractDigits(r.PostForm.Get("code"))
	if !totp.Verify(user.TOTPSecret, code, time.Now()) {
		a.DB.Audit(r.Context(), "user:"+user.Phone, "2fa_disable_failed", "", "reason=bad_code ip="+ip)
		http.Redirect(w, r, "/user/2fa?err=2fa_failed", http.StatusSeeOther)
		return
	}
	if err := a.DB.ClearUserTOTP(r.Context(), user.ID); err != nil {
		log.Printf("clear user totp %d: %v", user.ID, err)
		http.Redirect(w, r, "/user/2fa?err=internal", http.StatusSeeOther)
		return
	}
	clearTrustedCookie(w, r)
	a.DB.Audit(r.Context(), "user:"+user.Phone, "2fa_disabled", "", "ip="+ip)
	http.Redirect(w, r, "/user/2fa?ok=2fa_disabled", http.StatusSeeOther)
}

// handleUser2FAQR renders the provisioning otpauth:// QR PNG for the pending or live secret.
func (a *App) handleUser2FAQR(w http.ResponseWriter, r *http.Request) {
	user := a.currentUser(r)
	if user == nil {
		http.Error(w, "auth", http.StatusUnauthorized)
		return
	}
	secret := user.TOTPPending
	if secret == "" {
		secret = user.TOTPSecret
	}
	if secret == "" {
		http.Error(w, "no secret", http.StatusNotFound)
		return
	}
	uri := totp.ProvisioningURI(secret, user.Phone, "router-billing")
	writeQRPNG(w, uri, "no-store", "qr: ")
}

// extractDigits strips all non-ASCII-digit characters from s.
func extractDigits(s string) string {
	var b strings.Builder
	b.Grow(len(s))
	for i := 0; i < len(s); i++ {
		if c := s[i]; c >= '0' && c <= '9' {
			b.WriteByte(c)
		}
	}
	return b.String()
}

// prettySecret formats a base32 secret into uppercase 4-character groups separated by spaces.
func prettySecret(s string) string {
	if s == "" {
		return ""
	}
	var b strings.Builder
	b.Grow(len(s) + len(s)/4)
	n := 0
	for _, r := range s {
		if r == ' ' {
			continue
		}
		if n > 0 && n%4 == 0 {
			b.WriteByte(' ')
		}
		if r >= 'a' && r <= 'z' {
			r -= 'a' - 'A'
		}
		b.WriteRune(r)
		n++
	}
	return b.String()
}
