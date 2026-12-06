package server

import (
	"fmt"
	"net/http"
	"os"
	"strconv"
	"strings"
	"time"
)

// handleAdminHealth serves GET /admin/health with operational metrics, firewall status, and attention counts.
func (a *App) handleAdminHealth(w http.ResponseWriter, r *http.Request) {
	stats, _ := a.DB.Stats(r.Context())
	att, _ := a.DB.Attention(r.Context())
	fwMACs, fwErr := a.MACSvc.FW.List(r.Context())
	fwStatus := "ok"
	if fwErr != nil {
		fwStatus = fwErr.Error()
	}
	dbSize := int64(-1)
	if st, err := os.Stat(a.Cfg.DBPath); err == nil {
		dbSize = st.Size()
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"version":             a.Version,
		"uptime_seconds":      int(time.Since(a.StartAt).Seconds()),
		"db_path":             a.Cfg.DBPath,
		"db_size_bytes":       dbSize,
		"paid_iface":          a.Cfg.PaidIface,
		"wechat_enabled":      a.WeChat != nil,
		"alipay_enabled":      a.Alipay != nil,
		"mac_total":           stats.Total,
		"mac_active":          stats.Active,
		"mac_expired":         stats.Expired,
		"user_count":          stats.Users,
		"revenue_cents":       stats.RevenueCents,
		"firewall_set_count":  len(fwMACs),
		"firewall_set_status": fwStatus,
		"attention":           attentionMap(att),
	})
}

// handleAdminAuditNote records a manual operator note in audit_log (POST /admin/audit/note).
func (a *App) handleAdminAuditNote(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		http.Redirect(w, r, "/admin/audit", http.StatusSeeOther)
		return
	}
	if err := r.ParseForm(); err != nil {
		http.Error(w, "form", http.StatusBadRequest)
		return
	}
	note := truncateStr(r.PostForm.Get("note"), 1000)
	if note == "" {
		http.Redirect(w, r, "/admin/audit?err=empty_note", http.StatusSeeOther)
		return
	}
	actor := "admin"
	if tok := cookieValue(r, adminCookieName); tok != "" {
		if sess, _ := a.DB.GetSession(r.Context(), tok); sess != nil && sess.Subject != "" {
			actor = "admin:" + sess.Subject
		}
	}
	a.DB.Audit(r.Context(), actor, "manual_note", "", note+" ip="+clientIP(r))
	http.Redirect(w, r, "/admin/audit?ok=note", http.StatusSeeOther)
}

// handleAdminAudit renders GET /admin/audit with filterable audit history and action totals.
func (a *App) handleAdminAudit(w http.ResponseWriter, r *http.Request) {
	f := parseAuditFilter(r.URL.Query(), true, 300)
	entries, err := a.DB.SearchAudit(r.Context(), f)
	if err != nil {
		http.Error(w, "db", http.StatusInternalServerError)
		return
	}
	actions, _ := a.DB.DistinctAuditActions(r.Context())
	actors, _ := a.DB.DistinctAuditActors(r.Context())
	totalRows, _ := a.DB.CountAudit(r.Context())
	retention := a.Cfg.Security.AuditLogRetention()
	actionTotals, _ := a.DB.CountAuditActionsByDate(r.Context(), f.Since, f.Until)
	usagePct := 0
	if retention > 0 {
		usagePct = totalRows * 100 / retention
	}
	a.render(w, "admin_audit.html", a.adminCtx(r, "audit", map[string]any{
		"Entries":      entries,
		"Filter":       f,
		"Actions":      actions,
		"Actors":       actors,
		"ActionTotals": actionTotals,
		"TotalRows":    totalRows,
		"Retention":    retention,
		"UsagePct":     usagePct,
	}))
}

// handleAdminMACImport bulk-imports newline-separated `mac[,days[,label[,notes]]]` rows.
func (a *App) handleAdminMACImport(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		http.Redirect(w, r, "/admin/macs", http.StatusSeeOther)
		return
	}
	if err := r.ParseForm(); err != nil {
		http.Error(w, "form", http.StatusBadRequest)
		return
	}
	defaultDays, _ := strconv.Atoi(r.PostForm.Get("default_days"))
	if defaultDays <= 0 {
		defaultDays = 365
	}
	body := r.PostForm.Get("bulk")
	added, failed := 0, 0
	for _, line := range strings.Split(body, "\n") {
		line = strings.TrimSpace(line)
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		parts := strings.Split(line, ",")
		days := 0
		if len(parts) > 1 {
			days, _ = strconv.Atoi(strings.TrimSpace(parts[1]))
		}
		label := ""
		if len(parts) > 2 {
			label = parts[2]
		}
		notes := ""
		if len(parts) > 3 {
			notes = parts[3]
		}
		if _, _, ok := a.importOneMAC(r.Context(), parts[0], days, defaultDays, label, "imported", notes); ok {
			added++
		} else {
			failed++
		}
	}
	a.DB.Audit(r.Context(), "admin", "bulk_import", "",
		fmt.Sprintf("added=%d failed=%d", added, failed))
	http.Redirect(w, r, fmt.Sprintf("/admin/macs?ok=import&added=%d&failed=%d", added, failed), http.StatusSeeOther)
}

// handleAdminExportMACs streams MAC rows as CSV honoring optional q, status, and user_id filters.
func (a *App) handleAdminExportMACs(w http.ResponseWriter, r *http.Request) {
	q := r.URL.Query()
	qSearch := strings.TrimSpace(q.Get("q"))
	statusFilter := strings.TrimSpace(q.Get("status"))
	var userID int64
	if s := strings.TrimSpace(q.Get("user_id")); s != "" {
		if n, err := strconv.ParseInt(s, 10, 64); err == nil && n > 0 {
			userID = n
		}
	}

	macs, err := a.queryFilteredMACs(r.Context(), qSearch, statusFilter, userID, 5000, 0)
	if err != nil {
		http.Error(w, "db", http.StatusInternalServerError)
		return
	}

	filename := "macs.csv"
	if qSearch != "" || statusFilter != "" || userID > 0 {
		filename = "macs-filtered.csv"
	}
	cw := startCSV(w, filename, []string{"mac", "label", "status", "expires_at", "user_id", "created_at"})
	defer cw.Flush()
	for _, m := range macs {
		uid := ""
		if m.UserID != nil {
			uid = strconv.FormatInt(*m.UserID, 10)
		}
		_ = cw.Write([]string{
			m.Mac,
			m.Label,
			string(m.Status),
			m.ExpiresAt.UTC().Format(time.RFC3339),
			uid,
			m.CreatedAt.UTC().Format(time.RFC3339),
		})
	}
}

// handleAdminExportUsers streams user summaries (excluding secrets) as CSV honoring q, suspended, and totp filters.
func (a *App) handleAdminExportUsers(w http.ResponseWriter, r *http.Request) {
	q := r.URL.Query()
	qSearch := strings.TrimSpace(q.Get("q"))
	users, err := a.DB.SearchUsers(r.Context(), qSearch, 5000)
	if err != nil {
		http.Error(w, "db", http.StatusInternalServerError)
		return
	}
	suspendedFilter := q.Get("suspended")
	totpFilter := q.Get("totp")
	users = filterUsers(users, suspendedFilter, totpFilter)
	macCount, _ := a.DB.CountMACsByUser(r.Context())

	filename := "users.csv"
	if qSearch != "" || suspendedFilter != "" || totpFilter != "" {
		filename = "users-filtered.csv"
	}
	cw := startCSV(w, filename, []string{"id", "phone", "suspended", "totp_enabled", "macs", "created_at"})
	defer cw.Flush()
	for _, u := range users {
		_ = cw.Write([]string{
			strconv.FormatInt(u.ID, 10),
			u.Phone,
			bool01(u.Suspended),
			bool01(u.TOTPSecret != ""),
			strconv.Itoa(macCount[u.ID]),
			u.CreatedAt.UTC().Format(time.RFC3339),
		})
	}
}

// handleAdminExportSMSLog streams sms_log rows as CSV honoring phone, only_failed, since, until, and limit filters.
func (a *App) handleAdminExportSMSLog(w http.ResponseWriter, r *http.Request) {
	q := r.URL.Query()
	f := parseSMSLogFilter(q, parseBoundedInt(q.Get("limit"), 1000, 10000))
	logs, err := a.DB.SearchSMSLogs(r.Context(), f)
	if err != nil {
		http.Error(w, "db", http.StatusInternalServerError)
		return
	}
	filename := "sms-log.csv"
	if f.Phone != "" || f.OnlyFailed || f.Since != "" || f.Until != "" {
		filename = "sms-log-filtered.csv"
	}
	cw := startCSV(w, filename, []string{"id", "sent_at", "provider", "phone", "message", "success", "error_msg"})
	defer cw.Flush()
	for _, l := range logs {
		_ = cw.Write([]string{
			strconv.FormatInt(l.ID, 10),
			l.SentAt.UTC().Format(time.RFC3339),
			l.Provider,
			l.Phone,
			l.Message,
			bool01(l.Success),
			l.ErrorMsg,
		})
	}
}

// handleAdminExportWebhookLog streams webhook_deliveries rows as CSV honoring event_type, mac, only_failed, date, and limit filters.
func (a *App) handleAdminExportWebhookLog(w http.ResponseWriter, r *http.Request) {
	q := r.URL.Query()
	f := parseWebhookLogFilter(q, parseBoundedInt(q.Get("limit"), 1000, 10000))
	logs, err := a.DB.SearchWebhookDeliveries(r.Context(), f)
	if err != nil {
		http.Error(w, "db", http.StatusInternalServerError)
		return
	}
	filename := "webhook-log.csv"
	if f.EventType != "" || f.MAC != "" || f.OnlyFailed || f.Since != "" || f.Until != "" {
		filename = "webhook-log-filtered.csv"
	}
	cw := startCSV(w, filename, []string{"id", "sent_at", "event_type", "mac", "attempt", "status_code", "success", "duration_ms", "error_msg"})
	defer cw.Flush()
	for _, l := range logs {
		_ = cw.Write([]string{
			strconv.FormatInt(l.ID, 10),
			l.SentAt.UTC().Format(time.RFC3339),
			l.EventType,
			l.MAC,
			strconv.Itoa(l.Attempt),
			strconv.Itoa(l.StatusCode),
			bool01(l.Success),
			strconv.FormatInt(l.DurationMs, 10),
			l.ErrorMsg,
		})
	}
}

// handleAdminExportAudit streams audit_log rows as CSV honoring filter parameters.
func (a *App) handleAdminExportAudit(w http.ResponseWriter, r *http.Request) {
	q := r.URL.Query()
	f := parseAuditFilter(q, true, parseBoundedInt(q.Get("limit"), 1000, 10000))
	entries, err := a.DB.SearchAudit(r.Context(), f)
	if err != nil {
		http.Error(w, "db", http.StatusInternalServerError)
		return
	}
	cw := startCSV(w, "audit.csv", []string{"id", "at", "actor", "action", "target", "detail"})
	defer cw.Flush()
	for _, e := range entries {
		_ = cw.Write([]string{
			strconv.FormatInt(e.ID, 10),
			e.At.UTC().Format(time.RFC3339),
			e.Actor, e.Action, e.Target, e.Detail,
		})
	}
}

// handleAdminExportOrders streams orders as CSV honoring q, status, since, until, and user_id filters.
func (a *App) handleAdminExportOrders(w http.ResponseWriter, r *http.Request) {
	orders, err := a.queryOrdersFromValues(r.Context(), r.URL.Query(), 5000, 1000)
	if err != nil {
		http.Error(w, "db", http.StatusInternalServerError)
		return
	}
	cw := startCSV(w, "orders.csv", []string{"order_no", "mac", "plan", "days", "amount_cents", "status", "method", "trade_no", "user_id", "paid_at", "created_at"})
	defer cw.Flush()
	for _, o := range orders {
		uid := ""
		if o.UserID != nil {
			uid = strconv.FormatInt(*o.UserID, 10)
		}
		paid := ""
		if o.PaidAt != nil {
			paid = o.PaidAt.UTC().Format(time.RFC3339)
		}
		_ = cw.Write([]string{
			o.OrderNo, o.Mac, o.Plan, strconv.Itoa(o.Days),
			strconv.Itoa(o.AmountCents), string(o.Status), o.PaymentMethod, o.TradeNo,
			uid, paid, o.CreatedAt.UTC().Format(time.RFC3339),
		})
	}
}
