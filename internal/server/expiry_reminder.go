package server

import (
	"context"
	"log"
	"net/http"
	"strconv"
	"time"

	"router-billing/internal/models"
)

const expiryReminderInterval = 1 * time.Hour

// expiryReminderLoop checks hourly for soon-to-expire MACs and sends daily SMS reminders.
func (a *App) expiryReminderLoop(ctx context.Context) {
	if !a.smsAvailable() {
		log.Printf("expiry reminder: SMS not configured, skipping background loop")
		return
	}
	if a.Cfg.SMS.ExpiryReminderDisable {
		log.Printf("expiry reminder: disabled via config.sms.expiry_reminder_disable")
		return
	}
	t := time.NewTicker(expiryReminderInterval)
	defer t.Stop()
	a.sendExpiryReminders(ctx)
	for {
		select {
		case <-ctx.Done():
			return
		case <-t.C:
			a.sendExpiryReminders(ctx)
		}
	}
}

// sendExpiryReminders sends SMS reminders to owners of eligible soon-to-expire MACs
// and returns (sent, skipped, errored) counts.
func (a *App) sendExpiryReminders(ctx context.Context) (sent, skipped, errored int) {
	days := a.Cfg.SMS.ExpiryReminderWindowDays()
	macs, err := a.DB.ListExpiringMACsWithoutRecentReminder(ctx, days)
	if err != nil {
		log.Printf("expiry reminder list: %v", err)
		return 0, 0, 0
	}
	if len(macs) == 0 {
		return 0, 0, 0
	}
	userCache := make(map[int64]*models.User)
	provider := a.smsProviderName()
	for _, m := range macs {
		if m.UserID == nil {
			skipped++
			continue
		}
		uid := *m.UserID
		user, cached := userCache[uid]
		if !cached {
			user, _ = a.DB.GetUser(ctx, uid)
			userCache[uid] = user
		}
		if user == nil || user.Suspended {
			skipped++
			continue
		}
		body := formatExpiryReminderBody(m.Mac, m.Label, m.ExpiresAt)
		if err := a.SendSMS(ctx, user.Phone, body); err != nil {
			log.Printf("expiry reminder %s -> %s: %v", m.Mac, user.Phone, err)
			errored++
			a.DB.Audit(ctx, "system", "expiry_reminder_failed", m.Mac,
				"phone="+user.Phone+" err="+err.Error())
			continue
		}
		a.DB.Audit(ctx, "system", "expiry_reminder", m.Mac,
			"phone="+user.Phone+" provider="+provider)
		sent++
	}
	if sent+errored > 0 {
		log.Printf("expiry reminder pass: sent=%d skipped=%d errored=%d", sent, skipped, errored)
	}
	return sent, skipped, errored
}

// handleAdminExpiryReminderTrigger runs an immediate expiry-reminder pass (POST /admin/sms-log/expiry-reminders).
func (a *App) handleAdminExpiryReminderTrigger(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		http.Redirect(w, r, "/admin/sms-log", http.StatusSeeOther)
		return
	}
	if !a.smsAvailable() {
		http.Redirect(w, r, "/admin/sms-log?err=sms_disabled", http.StatusSeeOther)
		return
	}
	sent, skipped, errored := a.sendExpiryReminders(r.Context())
	sentS, skippedS, erroredS := strconv.Itoa(sent), strconv.Itoa(skipped), strconv.Itoa(errored)
	a.DB.Audit(r.Context(), "admin", "expiry_reminder_pass", "",
		"sent="+sentS+" skipped="+skippedS+" errored="+erroredS+" ip="+clientIP(r))
	loc := "/admin/sms-log?ok=reminders&sent=" + sentS + "&skipped=" + skippedS + "&errored=" + erroredS
	http.Redirect(w, r, loc, http.StatusSeeOther)
}

func formatExpiryReminderBody(mac, label string, expiresAt time.Time) string {
	days := int(time.Until(expiresAt) / (24 * time.Hour))
	if days < 1 {
		days = 1
	}
	target := mac
	if label != "" {
		target = label + " (" + mac + ")"
	}
	return "【router-billing】您的设备 " + target +
		" 套餐还有 " + strconv.Itoa(days) + " 天到期（" +
		expiresAt.Local().Format("01-02") + "）。请及时续费。"
}
