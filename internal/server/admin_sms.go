package server

import (
	"log"
	"net/http"
	"strings"

	"router-billing/internal/models"
	"router-billing/internal/sms"
)

// handleAdminSMSLog renders GET /admin/sms-log with persistent DB delivery logs
// and the console provider's in-memory ring buffer when active.
func (a *App) handleAdminSMSLog(w http.ResponseWriter, r *http.Request) {
	var consoleRecords []sms.Record
	available := a.smsAvailable()
	providerName := "none"
	if available {
		providerName = a.SMS.Name()
		if c, ok := a.SMS.P.(*sms.Console); ok {
			consoleRecords = c.Recent()
		}
	}
	q := r.URL.Query()
	f := parseSMSLogFilter(q, 100)
	dbLogs, _ := a.DB.SearchSMSLogs(r.Context(), f)

	a.render(w, "admin_sms_log.html", a.adminCtx(r, "sms-log", map[string]any{
		"Provider":         providerName,
		"Records":          consoleRecords,
		"DBLogs":           dbLogs,
		"Available":        available,
		"Query0":           queryFirstMap(q),
		"WindowDays":       a.Cfg.SMS.ExpiryReminderWindowDays(),
		"ReminderDisabled": a.Cfg.SMS.ExpiryReminderDisable,
		"PhoneFilter":      f.Phone,
		"OnlyFailed":       f.OnlyFailed,
		"Since":            f.Since,
		"Until":            f.Until,
	}))
}

// handleAdminSMSTest sends a manual test SMS via the configured provider (POST /admin/sms-log/test).
func (a *App) handleAdminSMSTest(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		http.Redirect(w, r, "/admin/sms-log", http.StatusSeeOther)
		return
	}
	if !a.smsAvailable() {
		http.Redirect(w, r, "/admin/sms-log?err=sms_disabled", http.StatusSeeOther)
		return
	}
	if err := r.ParseForm(); err != nil {
		http.Error(w, "form", http.StatusBadRequest)
		return
	}
	phone := strings.TrimSpace(r.PostForm.Get("phone"))
	if !models.ValidPhone(phone) {
		http.Redirect(w, r, "/admin/sms-log?err=bad_phone", http.StatusSeeOther)
		return
	}
	ip := clientIP(r)
	msg := truncateStr(r.PostForm.Get("message"), 500)
	if msg == "" {
		msg = "router-billing test message from " + ip
	}
	provider := a.SMS.Name()
	if err := a.SendSMS(r.Context(), phone, msg); err != nil {
		log.Printf("admin sms test %s: %v", phone, err)
		a.DB.Audit(r.Context(), "admin", "sms_test_failed", phone,
			"provider="+provider+" err="+err.Error()+" ip="+ip)
		http.Redirect(w, r, "/admin/sms-log?err=sms_failed", http.StatusSeeOther)
		return
	}
	a.DB.Audit(r.Context(), "admin", "sms_test", phone,
		"provider="+provider+" ip="+ip)
	http.Redirect(w, r, "/admin/sms-log?ok=sent", http.StatusSeeOther)
}
