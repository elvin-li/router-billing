package server

import (
	"context"
	"log"
	"net/http"
	"os"
	"strconv"
	"time"

	"router-billing/internal/notify"
)

// handleAdminMaintenance renders GET /admin/maintenance with backup, restore, and housekeeping controls.
func (a *App) handleAdminMaintenance(w http.ResponseWriter, r *http.Request) {
	pending := a.Cfg.DBPath + ".pending-restore"
	pendingSize := uint64(0)
	if st, err := os.Stat(pending); err == nil {
		pendingSize = uint64(st.Size())
	}
	dbSize := uint64(0)
	if st, err := os.Stat(a.Cfg.DBPath); err == nil {
		dbSize = uint64(st.Size())
	}
	a.render(w, "admin_maintenance.html", a.adminCtx(r, "maintenance", map[string]any{
		"DBPath":        a.Cfg.DBPath,
		"DBSize":        dbSize,
		"PendingPath":   pending,
		"PendingSize":   pendingSize,
		"BackupDir":     a.Cfg.Backup.Dir,
		"BackupEnabled": a.Cfg.Backup.Enabled,
		"BackupRetain":  a.Cfg.Backup.RetainDays,
		"WebhookURL":    a.Cfg.Webhook.URL,
		"WebhookSigned": a.Cfg.Webhook.Secret != "",
		"AuditKeep":     a.Cfg.Security.AuditLogRetention(),
		"Query0":        queryFirstMap(r.URL.Query()),
	}))
}

// handleAdminTestWebhook enqueues a test event onto Notifier (POST /admin/maintenance/test-webhook).
func (a *App) handleAdminTestWebhook(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		http.Redirect(w, r, "/admin/maintenance", http.StatusSeeOther)
		return
	}
	if a.Notifier == nil || a.Cfg.Webhook.URL == "" {
		http.Redirect(w, r, "/admin/maintenance?err=webhook_not_configured", http.StatusSeeOther)
		return
	}
	ip := clientIP(r)
	a.Notifier.Send(notifyTestEvent("admin", ip))
	log.Printf("admin test-webhook -> %s ip=%s", a.Cfg.Webhook.URL, ip)
	a.DB.Audit(r.Context(), "admin", "webhook_test", "",
		"url="+a.Cfg.Webhook.URL+" ip="+ip)
	http.Redirect(w, r, "/admin/maintenance?ok=webhook_test", http.StatusSeeOther)
}

func notifyTestEvent(actor, ip string) notify.Event {
	return notify.Event{
		Type:   "test",
		Actor:  actor,
		Detail: "manual webhook test ip=" + ip,
	}
}

func (a *App) runOptimizeNow(ctx context.Context) (int64, error) {
	start := time.Now()
	if _, err := a.DB.Exec(ctx, "PRAGMA optimize"); err != nil {
		return 0, err
	}
	return time.Since(start).Milliseconds(), nil
}

func (a *App) runExpireNow(ctx context.Context) (int, error) {
	expired, err := a.DB.ExpireDueMACs(ctx)
	if err != nil {
		return 0, err
	}
	if rerr := a.MACSvc.Resync(ctx); rerr != nil {
		log.Printf("expire-now resync: %v", rerr)
	}
	return len(expired), nil
}

// handleAdminOptimizeNow runs `PRAGMA optimize` immediately (POST /admin/maintenance/optimize-now).
func (a *App) handleAdminOptimizeNow(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		http.Redirect(w, r, "/admin/maintenance", http.StatusSeeOther)
		return
	}
	ip := clientIP(r)
	ms, err := a.runOptimizeNow(r.Context())
	if err != nil {
		log.Printf("admin optimize-now: %v", err)
		a.DB.Audit(r.Context(), "admin", "optimize_now_failed", "",
			"err="+err.Error()+" ip="+ip)
		http.Redirect(w, r, "/admin/maintenance?err=optimize_failed", http.StatusSeeOther)
		return
	}
	msStr := strconv.FormatInt(ms, 10)
	a.DB.Audit(r.Context(), "admin", "optimize_now", "", "ms="+msStr+" ip="+ip)
	http.Redirect(w, r, "/admin/maintenance?ok=optimize_now&ms="+msStr, http.StatusSeeOther)
}

// handleAdminExpireNow runs an immediate MAC expiry sweep and firewall resync (POST /admin/maintenance/expire-now).
func (a *App) handleAdminExpireNow(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		http.Redirect(w, r, "/admin/maintenance", http.StatusSeeOther)
		return
	}
	ip := clientIP(r)
	n, err := a.runExpireNow(r.Context())
	if err != nil {
		log.Printf("admin expire-now: %v", err)
		a.DB.Audit(r.Context(), "admin", "expire_now_failed", "",
			"err="+err.Error()+" ip="+ip)
		http.Redirect(w, r, "/admin/maintenance?err=expire_failed", http.StatusSeeOther)
		return
	}
	nStr := strconv.Itoa(n)
	a.DB.Audit(r.Context(), "admin", "expire_now", "", "expired="+nStr+" ip="+ip)
	http.Redirect(w, r, "/admin/maintenance?ok=expire_now&expired="+nStr, http.StatusSeeOther)
}

func (a *App) handleAdminLogTrim(w http.ResponseWriter, r *http.Request, basePath, actionName string, purge func(context.Context, int) error) {
	if r.Method != http.MethodPost {
		http.Redirect(w, r, basePath, http.StatusSeeOther)
		return
	}
	ip := clientIP(r)
	keep := a.Cfg.Security.AuditLogRetention()
	if err := purge(r.Context(), keep); err != nil {
		log.Printf("admin %s: %v", actionName, err)
		a.DB.Audit(r.Context(), "admin", actionName+"_failed", "",
			"err="+err.Error()+" ip="+ip)
		http.Redirect(w, r, basePath+"?err=trim_failed", http.StatusSeeOther)
		return
	}
	a.DB.Audit(r.Context(), "admin", actionName, "",
		"keep="+strconv.Itoa(keep)+" ip="+ip)
	http.Redirect(w, r, basePath+"?ok="+actionName, http.StatusSeeOther)
}

// handleAdminAuditTrim trims audit_log to the configured retention cap.
func (a *App) handleAdminAuditTrim(w http.ResponseWriter, r *http.Request) {
	a.handleAdminLogTrim(w, r, "/admin/audit", "audit_trim", a.DB.PurgeAuditLog)
}

// handleAdminSMSLogTrim trims sms_log to the configured retention cap.
func (a *App) handleAdminSMSLogTrim(w http.ResponseWriter, r *http.Request) {
	a.handleAdminLogTrim(w, r, "/admin/sms-log", "sms_log_trim", a.DB.PurgeSMSLog)
}

// handleAdminWebhookLogTrim trims webhook_deliveries to the configured retention cap.
func (a *App) handleAdminWebhookLogTrim(w http.ResponseWriter, r *http.Request) {
	a.handleAdminLogTrim(w, r, "/admin/webhook-log", "webhook_log_trim", a.DB.PurgeWebhookDeliveries)
}
