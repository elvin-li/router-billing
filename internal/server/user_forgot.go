package server

import (
	"crypto/rand"
	"encoding/binary"
	"log"
	"net/http"
	"strconv"
	"strings"
	"time"

	"router-billing/internal/models"
)

// SMS password-reset flow (/user/forgot-password and /user/forgot-password/verify),
// protected by per-IP and per-phone rate limiters plus a 5-attempt per-code cap.
const (
	pwResetCodeTTL     = 10 * time.Minute
	pwResetMaxAttempts = 5
	pwResetCodeLen     = 6
)

// genNumericCode returns a uniformly random decimal string of length n via rejection sampling.
func genNumericCode(n int) string {
	if n <= 0 {
		n = pwResetCodeLen
	}
	mod := uint64(1)
	for i := 0; i < n; i++ {
		mod *= 10
	}
	lim := (^uint64(0) / mod) * mod
	var (
		v   uint64
		buf [8]byte
	)
	for {
		_, _ = rand.Read(buf[:])
		v = binary.BigEndian.Uint64(buf[:])
		if v < lim {
			break
		}
	}
	v %= mod
	out := make([]byte, n)
	for i := n - 1; i >= 0; i-- {
		out[i] = byte('0' + v%10)
		v /= 10
	}
	return string(out)
}

func (a *App) handleUserForgotPassword(w http.ResponseWriter, r *http.Request) {
	if !a.smsAvailable() {
		http.Redirect(w, r, "/user/login?err=sms_unavailable", http.StatusSeeOther)
		return
	}
	if r.Method == http.MethodGet {
		a.render(w, "user_forgot_password.html", a.userCtx(r, "forgot", map[string]any{
			"Stage":    1,
			"SMSName":  a.smsProviderName(),
			"CodeTTLm": int(pwResetCodeTTL / time.Minute),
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
	ip := clientIP(r)
	if !a.pwResetIssueIPLimit.allow(ip) {
		a.renderForgot(w, r, 1, "", "rate_limited")
		return
	}
	if err := r.ParseForm(); err != nil {
		http.Error(w, "form", http.StatusBadRequest)
		return
	}
	phone := strings.TrimSpace(r.PostForm.Get("phone"))
	if !models.ValidPhone(phone) {
		a.renderForgot(w, r, 1, "", "bad_phone")
		return
	}
	if !a.pwResetIssuePhoneLimit.allow(phone) {
		a.renderForgot(w, r, 1, phone, "rate_limited")
		return
	}

	user, err := a.DB.GetUserByPhone(r.Context(), phone)
	if err != nil {
		log.Printf("forgot-password lookup %s: %v", phone, err)
		a.renderForgot(w, r, 1, phone, "internal")
		return
	}

	if user != nil && !user.Suspended {
		code := genNumericCode(pwResetCodeLen)
		hash, hErr := bcryptHash(code)
		if hErr != nil {
			a.renderForgot(w, r, 1, phone, "internal")
			return
		}
		if _, dbErr := a.DB.CreatePasswordReset(r.Context(), user.ID, hash, pwResetCodeTTL); dbErr != nil {
			log.Printf("forgot-password create row for %s: %v", phone, dbErr)
			a.renderForgot(w, r, 1, phone, "internal")
			return
		}
		body := "【router-billing】您的密码重置验证码：" + code + "，" +
			padMins(int(pwResetCodeTTL/time.Minute)) + "内有效。若非本人操作，请忽略。"
		if sErr := a.SendSMS(r.Context(), user.Phone, body); sErr != nil {
			log.Printf("forgot-password sms %s: %v", phone, sErr)
			a.renderForgot(w, r, 1, phone, "sms_failed")
			return
		}
		a.DB.Audit(r.Context(), "user:"+user.Phone, "password_reset_request",
			"", "provider="+a.smsProviderName()+" ip="+ip)
	} else {
		log.Printf("forgot-password: phone %s not found / suspended — silent success", phone)
	}

	a.renderForgot(w, r, 2, phone, "")
}

func (a *App) handleUserForgotPasswordVerify(w http.ResponseWriter, r *http.Request) {
	if !a.smsAvailable() {
		http.Redirect(w, r, "/user/login?err=sms_unavailable", http.StatusSeeOther)
		return
	}
	if r.Method != http.MethodPost {
		http.Redirect(w, r, "/user/forgot-password", http.StatusSeeOther)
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
	phone := strings.TrimSpace(r.PostForm.Get("phone"))
	code := strings.TrimSpace(r.PostForm.Get("code"))
	newPwd := r.PostForm.Get("new_password")
	if !models.ValidPhone(phone) {
		a.renderForgot(w, r, 2, phone, "bad_phone")
		return
	}
	ip := clientIP(r)
	if !a.pwResetVerifyIPLimit.allow(ip) {
		a.renderForgot(w, r, 2, phone, "rate_limited")
		return
	}
	if !a.pwResetVerifyPhoneLim.allow(phone) {
		a.renderForgot(w, r, 2, phone, "rate_limited")
		return
	}
	if len(code) != pwResetCodeLen || !allDigits(code) {
		a.renderForgot(w, r, 2, phone, "bad_code")
		return
	}
	if !a.passwordValidatorFor()(newPwd) {
		a.renderForgot(w, r, 2, phone, "bad_password")
		return
	}

	user, err := a.DB.GetUserByPhone(r.Context(), phone)
	if err != nil {
		log.Printf("forgot-verify lookup %s: %v", phone, err)
		a.renderForgot(w, r, 2, phone, "internal")
		return
	}
	if user == nil || user.Suspended {
		a.renderForgot(w, r, 2, phone, "bad_code")
		return
	}
	row, err := a.DB.GetActivePasswordReset(r.Context(), user.ID)
	if err != nil {
		log.Printf("forgot-verify get reset for %d: %v", user.ID, err)
		a.renderForgot(w, r, 2, phone, "internal")
		return
	}
	if row == nil {
		a.renderForgot(w, r, 2, phone, "expired")
		return
	}

	if !bcryptMatch(row.CodeHash, code) {
		n, _ := a.DB.BumpPasswordResetAttempts(r.Context(), row.ID)
		a.DB.Audit(r.Context(), "user:"+user.Phone, "password_reset_failed", "", "attempts="+strconv.Itoa(n)+" ip="+ip)
		if n >= pwResetMaxAttempts {
			_ = a.DB.DeletePasswordReset(r.Context(), row.ID)
			a.renderForgot(w, r, 2, phone, "too_many_attempts")
			return
		}
		a.renderForgot(w, r, 2, phone, "bad_code")
		return
	}

	hash, hErr := bcryptHash(newPwd)
	if hErr != nil {
		a.renderForgot(w, r, 2, phone, "internal")
		return
	}
	if err := a.DB.UpdateUserPassword(r.Context(), user.ID, hash); err != nil {
		log.Printf("forgot-verify update password %d: %v", user.ID, err)
		a.renderForgot(w, r, 2, phone, "internal")
		return
	}
	_ = a.DB.DeletePasswordReset(r.Context(), row.ID)
	if _, err := a.DB.DeleteSessionsByUserID(r.Context(), user.ID); err != nil {
		log.Printf("forgot-verify drop sessions %d: %v", user.ID, err)
	}
	a.DB.Audit(r.Context(), "user:"+user.Phone, "password_reset", "", "via=sms ip="+ip)
	http.Redirect(w, r, "/user/login?ok=password_reset", http.StatusSeeOther)
}

func (a *App) renderForgot(w http.ResponseWriter, r *http.Request, stage int, phone, errCode string) {
	extra := map[string]any{
		"Stage":    stage,
		"Phone":    phone,
		"SMSName":  a.smsProviderName(),
		"CodeTTLm": int(pwResetCodeTTL / time.Minute),
	}
	if errCode != "" {
		extra["Err"] = userErrLabel(errCode)
	}
	a.render(w, "user_forgot_password.html", a.userCtx(r, "forgot", extra))
}

func padMins(n int) string {
	if n <= 0 {
		return "10 分钟"
	}
	return strconv.Itoa(n) + " 分钟"
}

func allDigits(s string) bool {
	if s == "" {
		return false
	}
	for i := 0; i < len(s); i++ {
		if s[i] < '0' || s[i] > '9' {
			return false
		}
	}
	return true
}
