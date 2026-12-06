package server

import (
	"log"
	"net/http"
	"strconv"
	"strings"
	"time"
)

// Trusted-device ("remember this browser") 30-day second-factor bypass,
// evaluated only after the user's password has been verified.

func labelFromUserAgent(ua string) string {
	ua = strings.TrimSpace(ua)
	if ua == "" {
		return "(unknown browser)"
	}
	if len(ua) > 80 {
		ua = ua[:80] + "…"
	}
	return ua
}

func (a *App) consumeTrustedDeviceCookie(w http.ResponseWriter, r *http.Request, userID int64) bool {
	tok := cookieValue(r, userTrustedCookie)
	if tok == "" {
		return false
	}
	dev, err := a.DB.GetTrustedDevice(r.Context(), tok)
	if err != nil {
		log.Printf("trusted-device lookup: %v", err)
		return false
	}
	if dev == nil || dev.UserID != userID {
		clearTrustedCookie(w, r)
		return false
	}
	return true
}

func (a *App) issueTrustedDeviceCookie(w http.ResponseWriter, r *http.Request, userID int64) error {
	token := randomToken(32)
	if _, err := a.DB.CreateTrustedDevice(r.Context(), userID, token, labelFromUserAgent(r.Header.Get("User-Agent")), userTrustedTTL); err != nil {
		return err
	}
	setCookie(w, r, userTrustedCookie, token, "/user", int(userTrustedTTL.Seconds()), true)
	return nil
}

func clearTrustedCookie(w http.ResponseWriter, r *http.Request) {
	clearCookie(w, r, userTrustedCookie, "/user")
}

// handleUserTrustedDeviceRevoke revokes a single trusted device (POST /user/2fa/trusted-devices/revoke).
func (a *App) handleUserTrustedDeviceRevoke(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		http.Redirect(w, r, "/user/2fa", http.StatusSeeOther)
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
	deviceID, _ := strconv.ParseInt(r.PostForm.Get("device_id"), 10, 64)
	if deviceID <= 0 {
		http.Redirect(w, r, "/user/2fa?err=internal", http.StatusSeeOther)
		return
	}
	if err := a.DB.DeleteTrustedDevice(r.Context(), user.ID, deviceID); err != nil {
		log.Printf("revoke trusted device %d: %v", deviceID, err)
		http.Redirect(w, r, "/user/2fa?err=internal", http.StatusSeeOther)
		return
	}
	a.DB.Audit(r.Context(), "user:"+user.Phone, "2fa_trusted_device_revoked",
		strconv.FormatInt(deviceID, 10), "ip="+clientIP(r))
	http.Redirect(w, r, "/user/2fa?ok=device_revoked", http.StatusSeeOther)
}

// handleUserTrustedDeviceRevokeAll revokes all trusted devices for the user.
func (a *App) handleUserTrustedDeviceRevokeAll(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		http.Redirect(w, r, "/user/2fa", http.StatusSeeOther)
		return
	}
	user := a.currentUser(r)
	if user == nil {
		http.Redirect(w, r, "/user/login", http.StatusSeeOther)
		return
	}
	if err := a.DB.DeleteAllTrustedDevices(r.Context(), user.ID); err != nil {
		log.Printf("revoke all trusted devices for %d: %v", user.ID, err)
		http.Redirect(w, r, "/user/2fa?err=internal", http.StatusSeeOther)
		return
	}
	clearTrustedCookie(w, r)
	a.DB.Audit(r.Context(), "user:"+user.Phone, "2fa_trusted_devices_revoked_all",
		"", "ip="+clientIP(r))
	http.Redirect(w, r, "/user/2fa?ok=devices_revoked", http.StatusSeeOther)
}

func formatRelativeTime(t time.Time) string {
	d := time.Since(t)
	switch {
	case d < time.Minute:
		return "刚刚"
	case d < time.Hour:
		return strconv.Itoa(int(d/time.Minute)) + " 分钟前"
	case d < 24*time.Hour:
		return strconv.Itoa(int(d/time.Hour)) + " 小时前"
	default:
		return strconv.Itoa(int(d/(24*time.Hour))) + " 天前"
	}
}
