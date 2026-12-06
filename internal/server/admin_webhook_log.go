package server

import "net/http"

// handleAdminWebhookLog renders GET /admin/webhook-log with persistent webhook delivery history.
func (a *App) handleAdminWebhookLog(w http.ResponseWriter, r *http.Request) {
	f := parseWebhookLogFilter(r.URL.Query(), 200)
	logs, _ := a.DB.SearchWebhookDeliveries(r.Context(), f)
	a.render(w, "admin_webhook_log.html", a.adminCtx(r, "webhook-log", map[string]any{
		"Logs":       logs,
		"OnlyFailed": f.OnlyFailed,
		"EventType":  f.EventType,
		"MAC":        f.MAC,
		"Since":      f.Since,
		"Until":      f.Until,
		"WebhookURL": a.Cfg.Webhook.URL,
	}))
}
