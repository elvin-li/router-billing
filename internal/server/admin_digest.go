package server

import (
	"context"
	"log"
	"net/http"
	"strconv"
	"time"

	"router-billing/internal/db"
	"router-billing/internal/models"
)

// adminDigestLoop sends a daily operational summary SMS at the configured UTC hour (1..24)
// to AdminLoginAlertPhone when SMS and alert phone are both configured.
func (a *App) adminDigestLoop(ctx context.Context) {
	hour := a.Cfg.SMS.AdminDigestHour
	if hour <= 0 || hour > 24 {
		log.Printf("admin digest: disabled (admin_digest_hour=%d)", hour)
		return
	}
	if !a.smsAvailable() {
		log.Printf("admin digest: SMS provider not configured, loop skipped")
		return
	}
	if a.Cfg.SMS.AdminLoginAlertPhone == "" {
		log.Printf("admin digest: admin_login_alert_phone empty, loop skipped")
		return
	}
	if !models.ValidPhone(a.Cfg.SMS.AdminLoginAlertPhone) {
		log.Printf("admin digest: invalid admin_login_alert_phone %q, loop skipped", a.Cfg.SMS.AdminLoginAlertPhone)
		return
	}

	now := time.Now().UTC()
	target := time.Date(now.Year(), now.Month(), now.Day(), hour-1, 0, 0, 0, time.UTC)
	if target.Before(now) {
		target = target.Add(24 * time.Hour)
	}
	timer := time.NewTimer(time.Until(target))
	defer timer.Stop()

	for {
		log.Printf("admin digest: next send at %s UTC", target.Format(time.RFC3339))
		select {
		case <-ctx.Done():
			return
		case <-timer.C:
		}
		_, _ = a.sendAdminDigest(ctx)
		target = target.Add(24 * time.Hour)
		timer.Reset(time.Until(target))
	}
}

// sendAdminDigest collects daily operational stats, sends the digest SMS, and records an audit row.
func (a *App) sendAdminDigest(ctx context.Context) (db.AdminDigestStats, error) {
	stats, err := a.DB.AdminDigestStats(ctx)
	if err != nil {
		log.Printf("admin digest: stats: %v", err)
		return stats, err
	}
	body := formatAdminDigestBody(stats)
	phone := a.Cfg.SMS.AdminLoginAlertPhone
	if err := a.SendSMS(ctx, phone, body); err != nil {
		log.Printf("admin digest sms %s: %v", phone, err)
		a.DB.Audit(ctx, "system", "admin_digest_failed", "", "phone="+phone+" err="+err.Error())
		return stats, err
	}
	a.DB.Audit(ctx, "system", "admin_digest_sent", "",
		"phone="+phone+" revenue="+strconv.Itoa(stats.YesterdayRevenueCents)+
			" paid="+strconv.Itoa(stats.YesterdayPaidOrders)+
			" failed="+strconv.Itoa(stats.FailedOrdersToday)+
			" expiring="+strconv.Itoa(stats.ExpiringWithin3Days))
	return stats, nil
}

func formatAdminDigestBody(s db.AdminDigestStats) string {
	body := "【router-billing 日报】昨日营收 ¥" +
		formatYuan(s.YesterdayRevenueCents) +
		"（" + strconv.Itoa(s.YesterdayPaidOrders) + " 单）"
	if s.ExpiringWithin3Days > 0 {
		body += " · 未来 3 天 " + strconv.Itoa(s.ExpiringWithin3Days) + " 个 MAC 到期"
	}
	if s.FailedOrdersToday > 0 {
		body += " · 今日 " + strconv.Itoa(s.FailedOrdersToday) + " 单失败"
	}
	return body
}

// handleAdminDigestTrigger sends the daily digest SMS immediately (POST /admin/sms-log/digest).
func (a *App) handleAdminDigestTrigger(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		http.Redirect(w, r, "/admin/sms-log", http.StatusSeeOther)
		return
	}
	if !a.smsAvailable() {
		http.Redirect(w, r, "/admin/sms-log?err=sms_disabled", http.StatusSeeOther)
		return
	}
	if a.Cfg.SMS.AdminLoginAlertPhone == "" {
		http.Redirect(w, r, "/admin/sms-log?err=digest_no_phone", http.StatusSeeOther)
		return
	}
	if _, err := a.sendAdminDigest(r.Context()); err != nil {
		http.Redirect(w, r, "/admin/sms-log?err=sms_failed", http.StatusSeeOther)
		return
	}
	http.Redirect(w, r, "/admin/sms-log?ok=digest_sent", http.StatusSeeOther)
}
