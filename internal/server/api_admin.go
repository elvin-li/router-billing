// Programmatic admin JSON API gated by Bearer tokens from config.api_tokens.
// Read endpoints accept any valid token; write endpoints reject tokens with readonly=true.
package server

import (
	"database/sql"
	"encoding/json"
	"errors"
	"log"
	"net/http"
	"strconv"
	"strings"
	"time"

	"router-billing/internal/config"
	"router-billing/internal/db"
	"router-billing/internal/models"
)

func (a *App) requireAPITokenWrite(h func(w http.ResponseWriter, r *http.Request, actor string)) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		tok := a.matchBearerOrUnauthorized(w, r)
		if tok == nil {
			return
		}
		if r.Method != http.MethodGet && tok.ReadOnly {
			writeJSON(w, http.StatusForbidden, map[string]string{"error": "token is read-only"})
			return
		}
		h(w, r, "api:"+tokenLabel(tok))
	}
}

func (a *App) requireAPITokenRead(h func(w http.ResponseWriter, r *http.Request, actor string)) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		tok := a.matchBearerOrUnauthorized(w, r)
		if tok == nil {
			return
		}
		h(w, r, "api:"+tokenLabel(tok))
	}
}

func (a *App) matchBearerOrUnauthorized(w http.ResponseWriter, r *http.Request) *config.APIToken {
	hdr := r.Header.Get("Authorization")
	if !strings.HasPrefix(hdr, "Bearer ") {
		writeJSON(w, http.StatusUnauthorized, map[string]string{"error": "missing Bearer token"})
		return nil
	}
	tok := a.Cfg.MatchAPITokenFull(strings.TrimSpace(strings.TrimPrefix(hdr, "Bearer ")))
	if tok == nil {
		writeJSON(w, http.StatusUnauthorized, map[string]string{"error": "invalid token"})
		return nil
	}
	if tok.RateLimitPerMin > 0 && !a.apiTokenAllow(tokenLabel(tok), tok.RateLimitPerMin) {
		writeJSON(w, http.StatusTooManyRequests, map[string]string{"error": "rate limit exceeded"})
		return nil
	}
	return tok
}

func (a *App) apiTokenAllow(label string, perMin int) bool {
	a.apiTokenLimiterMu.Lock()
	if a.apiTokenLimiter == nil {
		a.apiTokenLimiter = map[string]*rateLimiter{}
	}
	rl, ok := a.apiTokenLimiter[label]
	if !ok || rl.max != perMin {
		rl = newRateLimiter(perMin, time.Minute)
		a.apiTokenLimiter[label] = rl
	}
	a.apiTokenLimiterMu.Unlock()
	return rl.allow(label)
}

func tokenLabel(t *config.APIToken) string {
	if t.Label == "" {
		return "unnamed-token"
	}
	return t.Label
}

// handleAPIHealth serves GET /api/admin/health with the same payload as /admin/health.
func (a *App) handleAPIHealth(w http.ResponseWriter, r *http.Request, _ string) {
	a.handleAdminHealth(w, r)
}

// handleAPIMACList serves GET /api/admin/macs?q=&status=&user_id=&limit= (default limit 200, max 1000).
func (a *App) handleAPIMACList(w http.ResponseWriter, r *http.Request, _ string) {
	q := r.URL.Query()
	limit := parseBoundedInt(q.Get("limit"), 200, 1000)
	statusFilter := strings.TrimSpace(q.Get("status"))
	qSearch := strings.TrimSpace(q.Get("q"))
	var userID int64
	if userIDStr := strings.TrimSpace(q.Get("user_id")); userIDStr != "" {
		n, err := strconv.ParseInt(userIDStr, 10, 64)
		if err != nil || n <= 0 {
			writeJSON(w, http.StatusBadRequest, map[string]string{"error": "bad user_id"})
			return
		}
		userID = n
	}

	macs, err := a.queryFilteredMACs(r.Context(), qSearch, statusFilter, userID, limit, limit)
	if err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": err.Error()})
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"macs": macs, "count": len(macs)})
}

// handleAPIVersion serves GET /api/admin/version without touching SQLite.
func (a *App) handleAPIVersion(w http.ResponseWriter, r *http.Request, _ string) {
	if r.Method != http.MethodGet {
		writeJSON(w, http.StatusMethodNotAllowed, map[string]string{"error": "GET only"})
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"version":        a.Version,
		"uptime_seconds": int(time.Since(a.StartAt).Seconds()),
		"wechat_enabled": a.WeChat != nil,
		"alipay_enabled": a.Alipay != nil,
	})
}

// handleAPIPlansSales serves GET /api/admin/plans/sales?days=N (default 30, max 3650).
func (a *App) handleAPIPlansSales(w http.ResponseWriter, r *http.Request, _ string) {
	if r.Method != http.MethodGet {
		writeJSON(w, http.StatusMethodNotAllowed, map[string]string{"error": "GET only"})
		return
	}
	days := parseBoundedInt(r.URL.Query().Get("days"), 30, 3650)
	sales, err := a.DB.PlanSalesSince(r.Context(), days)
	if err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": err.Error()})
		return
	}
	type apiPlanSale struct {
		Plan         string `json:"plan"`
		Orders       int    `json:"orders"`
		RevenueCents int    `json:"revenue_cents"`
	}
	out := make([]apiPlanSale, 0, len(sales))
	for _, p := range sales {
		out = append(out, apiPlanSale{
			Plan: p.Plan, Orders: p.OrdersCount, RevenueCents: p.TotalCents,
		})
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"plans": out,
		"days":  days,
	})
}

// handleAPIMACLabel updates a MAC row's label (POST /api/admin/macs/label).
func (a *App) handleAPIMACLabel(w http.ResponseWriter, r *http.Request, actor string) {
	if r.Method != http.MethodPost {
		writeJSON(w, http.StatusMethodNotAllowed, map[string]string{"error": "POST only"})
		return
	}
	var req struct {
		MAC   string `json:"mac"`
		Label string `json:"label"`
	}
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "bad json: " + err.Error()})
		return
	}
	normalized, ok := models.NormalizeMAC(req.MAC)
	if !ok {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid mac"})
		return
	}
	m, err := a.DB.GetMAC(r.Context(), normalized)
	if err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": err.Error()})
		return
	}
	if m == nil {
		writeJSON(w, http.StatusNotFound, map[string]string{"error": "mac not found"})
		return
	}
	label := truncateStr(req.Label, 64)
	if err := a.DB.SetMACLabel(r.Context(), normalized, label); err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": err.Error()})
		return
	}
	a.DB.Audit(r.Context(), actor, "mac_label", normalized,
		"label="+label+" via=api ip="+clientIP(r))
	writeJSON(w, http.StatusOK, map[string]any{
		"status": "ok",
		"mac":    normalized,
	})
}

// handleAPIMACNotes overwrites a MAC row's support notes field (POST /api/admin/macs/notes).
func (a *App) handleAPIMACNotes(w http.ResponseWriter, r *http.Request, actor string) {
	if r.Method != http.MethodPost {
		writeJSON(w, http.StatusMethodNotAllowed, map[string]string{"error": "POST only"})
		return
	}
	var req struct {
		MAC   string `json:"mac"`
		Notes string `json:"notes"`
	}
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "bad json: " + err.Error()})
		return
	}
	normalized, ok := models.NormalizeMAC(req.MAC)
	if !ok {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid mac"})
		return
	}
	m, err := a.DB.GetMAC(r.Context(), normalized)
	if err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": err.Error()})
		return
	}
	if m == nil {
		writeJSON(w, http.StatusNotFound, map[string]string{"error": "mac not found"})
		return
	}
	notes := truncateStr(req.Notes, 1000)
	if err := a.DB.SetMACNotes(r.Context(), normalized, notes); err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": err.Error()})
		return
	}
	a.DB.Audit(r.Context(), actor, "mac_notes", normalized,
		"len="+strconv.Itoa(len(notes))+" via=api ip="+clientIP(r))
	writeJSON(w, http.StatusOK, map[string]any{
		"status": "ok",
		"mac":    normalized,
	})
}

// handleAPIMACGet serves GET /api/admin/macs/get?mac=... with MAC state, stripped owner summary, sighting, orders, and audit trail.
func (a *App) handleAPIMACGet(w http.ResponseWriter, r *http.Request, _ string) {
	if r.Method != http.MethodGet {
		writeJSON(w, http.StatusMethodNotAllowed, map[string]string{"error": "GET only"})
		return
	}
	macStr := strings.TrimSpace(r.URL.Query().Get("mac"))
	if macStr == "" {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "mac required"})
		return
	}
	normalized, ok := models.NormalizeMAC(macStr)
	if !ok {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid mac"})
		return
	}
	m, err := a.DB.GetMAC(r.Context(), normalized)
	if err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": err.Error()})
		return
	}
	if m == nil {
		writeJSON(w, http.StatusNotFound, map[string]string{"error": "mac not found"})
		return
	}
	type apiOwner struct {
		ID          int64     `json:"id"`
		Phone       string    `json:"phone"`
		Suspended   bool      `json:"suspended"`
		TOTPEnabled bool      `json:"totp_enabled"`
		CreatedAt   time.Time `json:"created_at"`
	}
	var ownerOut *apiOwner
	if m.UserID != nil {
		if u, _ := a.DB.GetUser(r.Context(), *m.UserID); u != nil {
			ownerOut = &apiOwner{
				ID:          u.ID,
				Phone:       u.Phone,
				Suspended:   u.Suspended,
				TOTPEnabled: u.TOTPSecret != "",
				CreatedAt:   u.CreatedAt,
			}
		}
	}
	sighting, _ := a.DB.GetSightingForMAC(r.Context(), normalized)
	orders, _ := a.DB.SearchOrders(r.Context(), normalized, "", 50)
	timeline, _ := a.DB.SearchAudit(r.Context(), db.AuditFilter{
		Target: normalized,
		Limit:  200,
	})
	writeJSON(w, http.StatusOK, map[string]any{
		"mac":      m,
		"owner":    ownerOut,
		"sighting": sighting,
		"orders":   orders,
		"audit":    timeline,
	})
}

// handleAPISessions serves GET /api/admin/sessions?kind=admin|user, omitting raw session tokens.
func (a *App) handleAPISessions(w http.ResponseWriter, r *http.Request, _ string) {
	if r.Method != http.MethodGet {
		writeJSON(w, http.StatusMethodNotAllowed, map[string]string{"error": "GET only"})
		return
	}
	kindFilter := strings.TrimSpace(r.URL.Query().Get("kind"))
	if kindFilter != "" && kindFilter != "admin" && kindFilter != "user" {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "kind must be admin or user"})
		return
	}
	all, err := a.DB.ListActiveSessions(r.Context(), 500)
	if err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": err.Error()})
		return
	}
	type apiSession struct {
		Kind      string    `json:"kind"`
		Subject   string    `json:"subject,omitempty"`
		UserID    *int64    `json:"user_id,omitempty"`
		ExpiresAt time.Time `json:"expires_at"`
	}
	out := make([]apiSession, 0, len(all))
	for _, s := range all {
		if kindFilter != "" && s.Kind != kindFilter {
			continue
		}
		out = append(out, apiSession{
			Kind:      s.Kind,
			Subject:   s.Subject,
			UserID:    s.UserID,
			ExpiresAt: s.ExpiresAt,
		})
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"sessions": out,
		"count":    len(out),
	})
}

// handleAPIAuditTotals serves GET /api/admin/audit/totals?since=&until= with per-action frequencies.
func (a *App) handleAPIAuditTotals(w http.ResponseWriter, r *http.Request, _ string) {
	if r.Method != http.MethodGet {
		writeJSON(w, http.StatusMethodNotAllowed, map[string]string{"error": "GET only"})
		return
	}
	q := r.URL.Query()
	totals, err := a.DB.CountAuditActionsByDate(r.Context(),
		strings.TrimSpace(q.Get("since")),
		strings.TrimSpace(q.Get("until")))
	if err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": err.Error()})
		return
	}
	type apiTotal struct {
		Action string `json:"action"`
		Count  int    `json:"count"`
	}
	out := make([]apiTotal, 0, len(totals))
	sum := 0
	for _, t := range totals {
		out = append(out, apiTotal{Action: t.Action, Count: t.Count})
		sum += t.Count
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"totals": out,
		"total":  sum,
	})
}

// handleAPIAuditDistinct serves GET /api/admin/audit/distinct?field=actor|action.
func (a *App) handleAPIAuditDistinct(w http.ResponseWriter, r *http.Request, _ string) {
	if r.Method != http.MethodGet {
		writeJSON(w, http.StatusMethodNotAllowed, map[string]string{"error": "GET only"})
		return
	}
	var (
		values []string
		err    error
	)
	switch strings.TrimSpace(r.URL.Query().Get("field")) {
	case "actor":
		values, err = a.DB.DistinctAuditActors(r.Context())
	case "action":
		values, err = a.DB.DistinctAuditActions(r.Context())
	default:
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "field must be actor or action"})
		return
	}
	if err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": err.Error()})
		return
	}
	if values == nil {
		values = []string{}
	}
	writeJSON(w, http.StatusOK, map[string]any{"values": values})
}

// handleAPISightings serves GET /api/admin/sightings?since_hours=N (default 24, max 720).
func (a *App) handleAPISightings(w http.ResponseWriter, r *http.Request, _ string) {
	if r.Method != http.MethodGet {
		writeJSON(w, http.StatusMethodNotAllowed, map[string]string{"error": "GET only"})
		return
	}
	hours := parseBoundedInt(r.URL.Query().Get("since_hours"), 24, 720)
	sightings, err := a.DB.ListRecentSightings(r.Context(), time.Duration(hours)*time.Hour)
	if err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": err.Error()})
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"sightings": sightings,
		"count":     len(sightings),
	})
}

// handleAPIDashboard serves GET /api/admin/dashboard with operational snapshot and attention counts.
func (a *App) handleAPIDashboard(w http.ResponseWriter, r *http.Request, _ string) {
	if r.Method != http.MethodGet {
		writeJSON(w, http.StatusMethodNotAllowed, map[string]string{"error": "GET only"})
		return
	}
	snap, _ := a.DB.DashboardSnapshot(r.Context())
	att, _ := a.DB.Attention(r.Context())
	writeJSON(w, http.StatusOK, map[string]any{
		"snapshot": map[string]int{
			"today_revenue_cents":        snap.TodayRevenueCents,
			"today_paid_orders":          snap.TodayPaidOrders,
			"today_new_users":            snap.TodayNewUsers,
			"today_new_macs":             snap.TodayNewMACs,
			"week7_revenue_cents":        snap.Week7RevenueCents,
			"week7_paid_orders":          snap.Week7PaidOrders,
			"month30_revenue_cents":      snap.Month30RevenueCents,
			"month30_paid_orders":        snap.Month30PaidOrders,
			"month30_new_users":          snap.Month30NewUsers,
			"prev_month30_revenue_cents": snap.PrevMonth30RevenueCents,
			"prev_month30_paid_orders":   snap.PrevMonth30PaidOrders,
			"prev_month30_new_users":     snap.PrevMonth30NewUsers,
			"active_sessions":            snap.ActiveSessions,
		},
		"attention": attentionMap(att),
	})
}

// handleAPIUserSuspend toggles user suspension and revokes sessions when suspending (POST /api/admin/users/suspend).
func (a *App) handleAPIUserSuspend(w http.ResponseWriter, r *http.Request, actor string) {
	if r.Method != http.MethodPost {
		writeJSON(w, http.StatusMethodNotAllowed, map[string]string{"error": "POST only"})
		return
	}
	var req struct {
		UserID  int64 `json:"user_id"`
		Suspend bool  `json:"suspend"`
	}
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "bad json: " + err.Error()})
		return
	}
	if req.UserID <= 0 {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "user_id required"})
		return
	}
	user, err := a.DB.GetUser(r.Context(), req.UserID)
	if err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": err.Error()})
		return
	}
	if user == nil {
		writeJSON(w, http.StatusNotFound, map[string]string{"error": "user not found"})
		return
	}
	if err := a.DB.SuspendUser(r.Context(), req.UserID, req.Suspend); err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": err.Error()})
		return
	}
	action := "user_unsuspend"
	if req.Suspend {
		action = "user_suspend"
		_, _ = a.DB.DeleteSessionsByUserID(r.Context(), req.UserID)
	}
	a.DB.Audit(r.Context(), actor, action, strconv.FormatInt(req.UserID, 10),
		"via=api ip="+clientIP(r))
	writeJSON(w, http.StatusOK, map[string]any{
		"status":    "ok",
		"user_id":   req.UserID,
		"suspended": req.Suspend,
	})
}

// handleAPIUserNotifyExpiry updates a user's SMS expiry-reminder preference (POST /api/admin/users/notify-expiry).
func (a *App) handleAPIUserNotifyExpiry(w http.ResponseWriter, r *http.Request, actor string) {
	if r.Method != http.MethodPost {
		writeJSON(w, http.StatusMethodNotAllowed, map[string]string{"error": "POST only"})
		return
	}
	var req struct {
		UserID int64 `json:"user_id"`
		On     bool  `json:"on"`
	}
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "bad json: " + err.Error()})
		return
	}
	if req.UserID <= 0 {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "user_id required"})
		return
	}
	user, err := a.DB.GetUser(r.Context(), req.UserID)
	if err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": err.Error()})
		return
	}
	if user == nil {
		writeJSON(w, http.StatusNotFound, map[string]string{"error": "user not found"})
		return
	}
	if err := a.DB.SetUserNotifyExpiry(r.Context(), req.UserID, req.On); err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": err.Error()})
		return
	}
	a.DB.Audit(r.Context(), actor, "user_notify_pref", strconv.FormatInt(req.UserID, 10),
		"on="+bool01(req.On)+" via=api ip="+clientIP(r))
	writeJSON(w, http.StatusOK, map[string]any{
		"status":        "ok",
		"user_id":       req.UserID,
		"notify_expiry": req.On,
	})
}

// apiUserSummary exposes non-sensitive user fields for /api/admin/users.
type apiUserSummary struct {
	ID          int64     `json:"id"`
	Phone       string    `json:"phone"`
	Suspended   bool      `json:"suspended"`
	TOTPEnabled bool      `json:"totp_enabled"`
	MACs        int       `json:"macs"`
	CreatedAt   time.Time `json:"created_at"`
}

// apiVoucher exposes voucher metadata with a truncated code prefix so read tokens cannot harvest redeemable codes.
type apiVoucher struct {
	ID             int64      `json:"id"`
	CodePrefix     string     `json:"code_prefix"`
	Days           int        `json:"days"`
	Label          string     `json:"label,omitempty"`
	Batch          string     `json:"batch,omitempty"`
	ExpiresAt      *time.Time `json:"expires_at,omitempty"`
	RedeemedAt     *time.Time `json:"redeemed_at,omitempty"`
	RedeemedByMac  string     `json:"redeemed_by_mac,omitempty"`
	RedeemedUserID *int64     `json:"redeemed_user_id,omitempty"`
	Revoked        bool       `json:"revoked"`
	CreatedAt      time.Time  `json:"created_at"`
}

// handleAPIVoucherList serves GET /api/admin/vouchers?batch=&limit= (default 200, max 1000).
func (a *App) handleAPIVoucherList(w http.ResponseWriter, r *http.Request, _ string) {
	q := r.URL.Query()
	limit := parseBoundedInt(q.Get("limit"), 200, 1000)
	vouchers, err := a.DB.ListVouchers(r.Context(), q.Get("batch"), limit)
	if err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": err.Error()})
		return
	}
	out := make([]apiVoucher, 0, len(vouchers))
	for _, v := range vouchers {
		out = append(out, apiVoucher{
			ID:             v.ID,
			CodePrefix:     voucherCodePrefix(v.Code),
			Days:           v.Days,
			Label:          v.Label,
			Batch:          v.Batch,
			ExpiresAt:      v.ExpiresAt,
			RedeemedAt:     v.RedeemedAt,
			RedeemedByMac:  v.RedeemedByMac,
			RedeemedUserID: v.RedeemedUserID,
			Revoked:        v.Revoked,
			CreatedAt:      v.CreatedAt,
		})
	}
	writeJSON(w, http.StatusOK, map[string]any{"vouchers": out})
}

func voucherCodePrefix(code string) string {
	if len(code) <= 4 {
		return code
	}
	return code[:4] + "…"
}

type apiAuditEntry struct {
	ID     int64     `json:"id"`
	At     time.Time `json:"at"`
	Actor  string    `json:"actor"`
	Action string    `json:"action"`
	Target string    `json:"target,omitempty"`
	Detail string    `json:"detail,omitempty"`
}

// handleAPIAuditList serves GET /api/admin/audit (default limit 200, max 1000).
func (a *App) handleAPIAuditList(w http.ResponseWriter, r *http.Request, _ string) {
	q := r.URL.Query()
	f := parseAuditFilter(q, false, parseBoundedInt(q.Get("limit"), 200, 1000))
	entries, err := a.DB.SearchAudit(r.Context(), f)
	if err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": err.Error()})
		return
	}
	out := make([]apiAuditEntry, 0, len(entries))
	for _, e := range entries {
		out = append(out, apiAuditEntry{
			ID: e.ID, At: e.At, Actor: e.Actor, Action: e.Action,
			Target: e.Target, Detail: e.Detail,
		})
	}
	writeJSON(w, http.StatusOK, map[string]any{"entries": out})
}

// handleAPIOrderList serves GET /api/admin/orders?limit=&status= (default limit 100, max 500).
func (a *App) handleAPIOrderList(w http.ResponseWriter, r *http.Request, _ string) {
	q := r.URL.Query()
	limit := parseBoundedInt(q.Get("limit"), 100, 500)
	orders, err := a.DB.ListOrders(r.Context(), limit)
	if err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": err.Error()})
		return
	}
	if status := q.Get("status"); status != "" {
		filtered := orders[:0]
		for _, o := range orders {
			if string(o.Status) == status {
				filtered = append(filtered, o)
			}
		}
		orders = filtered
	}
	writeJSON(w, http.StatusOK, map[string]any{"orders": orders})
}

// handleAPIUserList serves GET /api/admin/users?q=&limit=&suspended=&totp= (default limit 200, max 500).
func (a *App) handleAPIUserList(w http.ResponseWriter, r *http.Request, _ string) {
	q := r.URL.Query()
	qstr := strings.TrimSpace(q.Get("q"))
	limit := parseBoundedInt(q.Get("limit"), 200, 500)
	users, err := a.DB.SearchUsers(r.Context(), qstr, limit)
	if err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": err.Error()})
		return
	}
	users = filterUsers(users, q.Get("suspended"), q.Get("totp"))
	macCount, _ := a.DB.CountMACsByUser(r.Context())

	out := make([]apiUserSummary, 0, len(users))
	for _, u := range users {
		out = append(out, apiUserSummary{
			ID:          u.ID,
			Phone:       u.Phone,
			Suspended:   u.Suspended,
			TOTPEnabled: u.TOTPSecret != "",
			MACs:        macCount[u.ID],
			CreatedAt:   u.CreatedAt,
		})
	}
	writeJSON(w, http.StatusOK, map[string]any{"users": out, "count": len(out)})
}

type apiGrantReq struct {
	MAC   string `json:"mac"`
	Days  int    `json:"days"`
	Label string `json:"label"`
}

// handleAPIMACGrant grants or extends MAC access (POST /api/admin/macs/grant).
func (a *App) handleAPIMACGrant(w http.ResponseWriter, r *http.Request, actor string) {
	if r.Method != http.MethodPost {
		writeJSON(w, http.StatusMethodNotAllowed, map[string]string{"error": "POST only"})
		return
	}
	var req apiGrantReq
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "bad json: " + err.Error()})
		return
	}
	mac, ok := models.NormalizeMAC(req.MAC)
	if !ok {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid mac"})
		return
	}
	if req.Days <= 0 || req.Days > 3650 {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "days must be in 1..3650"})
		return
	}
	label := strings.TrimSpace(req.Label)
	if label == "" {
		label = actor
	}
	m, err := a.MACSvc.Extend(r.Context(), mac, label, req.Days, nil)
	if err != nil {
		log.Printf("api grant %s: %v", mac, err)
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": err.Error()})
		return
	}
	a.DB.Audit(r.Context(), actor, "grant", mac, "days="+strconv.Itoa(req.Days)+" via=api ip="+clientIP(r))
	writeJSON(w, http.StatusOK, map[string]any{"mac": m})
}

type apiRevokeReq struct {
	MAC string `json:"mac"`
}

type apiSMSReq struct {
	Phone   string `json:"phone"`
	Message string `json:"message"`
}

type apiMACImportRow struct {
	MAC   string `json:"mac"`
	Days  int    `json:"days,omitempty"`
	Label string `json:"label,omitempty"`
	Notes string `json:"notes,omitempty"`
}

type apiMACImportReq struct {
	DefaultDays int               `json:"default_days,omitempty"`
	MACs        []apiMACImportRow `json:"macs"`
}

// handleAPIMACImport bulk-grants up to 1000 MAC entries (POST /api/admin/macs/import).
func (a *App) handleAPIMACImport(w http.ResponseWriter, r *http.Request, actor string) {
	if r.Method != http.MethodPost {
		writeJSON(w, http.StatusMethodNotAllowed, map[string]string{"error": "POST only"})
		return
	}
	var req apiMACImportReq
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "bad json: " + err.Error()})
		return
	}
	if len(req.MACs) == 0 {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "macs required"})
		return
	}
	if len(req.MACs) > 1000 {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "too many rows (max 1000)"})
		return
	}
	defaultDays := req.DefaultDays
	if defaultDays <= 0 {
		defaultDays = 30
	}
	ip := clientIP(r)
	added, failed := 0, 0
	for _, row := range req.MACs {
		mac, days, ok := a.importOneMAC(r.Context(), row.MAC, row.Days, defaultDays, row.Label, "", row.Notes)
		if !ok {
			failed++
			continue
		}
		a.DB.Audit(r.Context(), actor, "grant", mac,
			"days="+strconv.Itoa(days)+" via=api ip="+ip)
		added++
	}
	writeJSON(w, http.StatusOK, map[string]any{"added": added, "failed": failed})
}

type apiRefundReq struct {
	OrderNo string `json:"order_no"`
	Reason  string `json:"reason,omitempty"`
}

// handleAPIOrderRefund marks a paid order refunded and rolls back MAC subscription time (POST /api/admin/orders/refund).
func (a *App) handleAPIOrderRefund(w http.ResponseWriter, r *http.Request, actor string) {
	if r.Method != http.MethodPost {
		writeJSON(w, http.StatusMethodNotAllowed, map[string]string{"error": "POST only"})
		return
	}
	var req apiRefundReq
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "bad json: " + err.Error()})
		return
	}
	orderNo := strings.TrimSpace(req.OrderNo)
	if orderNo == "" {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "order_no required"})
		return
	}
	reason := truncateStr(req.Reason, 200)
	mac, err := a.refundOrderAndResync(r.Context(), orderNo, reason)
	if err != nil {
		log.Printf("api refund %s: %v", orderNo, err)
		status := http.StatusInternalServerError
		switch {
		case strings.Contains(err.Error(), "not found"):
			status = http.StatusNotFound
		case strings.Contains(err.Error(), "only paid"):
			status = http.StatusConflict
		}
		writeJSON(w, status, map[string]string{"error": err.Error()})
		return
	}
	a.DB.Audit(r.Context(), actor, "order_refunded", orderNo,
		"reason="+reason+" via=api ip="+clientIP(r))
	writeJSON(w, http.StatusOK, map[string]any{
		"status": "refunded",
		"mac":    mac,
	})
}

// handleAPISMSSend sends an SMS via the configured provider (POST /api/admin/sms/send).
func (a *App) handleAPISMSSend(w http.ResponseWriter, r *http.Request, actor string) {
	if r.Method != http.MethodPost {
		writeJSON(w, http.StatusMethodNotAllowed, map[string]string{"error": "POST only"})
		return
	}
	if !a.smsAvailable() {
		writeJSON(w, http.StatusServiceUnavailable, map[string]string{"error": "sms provider not configured"})
		return
	}
	var req apiSMSReq
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "bad json: " + err.Error()})
		return
	}
	phone := strings.TrimSpace(req.Phone)
	if !models.ValidPhone(phone) {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid phone"})
		return
	}
	msg := truncateStr(req.Message, 500)
	if msg == "" {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "message is required"})
		return
	}
	ip := clientIP(r)
	provider := a.SMS.Name()
	if err := a.SendSMS(r.Context(), phone, msg); err != nil {
		log.Printf("api sms %s: %v", phone, err)
		a.DB.Audit(r.Context(), actor, "sms_test_failed", phone,
			"provider="+provider+" err="+err.Error()+" ip="+ip)
		writeJSON(w, http.StatusBadGateway, map[string]string{"error": err.Error()})
		return
	}
	a.DB.Audit(r.Context(), actor, "sms_test", phone,
		"provider="+provider+" via=api ip="+ip)
	writeJSON(w, http.StatusOK, map[string]any{"status": "sent", "provider": provider})
}

// handleAPIMACRevoke deletes a MAC from DB and firewall (POST /api/admin/macs/revoke).
func (a *App) handleAPIMACRevoke(w http.ResponseWriter, r *http.Request, actor string) {
	if r.Method != http.MethodPost {
		writeJSON(w, http.StatusMethodNotAllowed, map[string]string{"error": "POST only"})
		return
	}
	var req apiRevokeReq
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "bad json: " + err.Error()})
		return
	}
	mac, ok := models.NormalizeMAC(req.MAC)
	if !ok {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid mac"})
		return
	}
	if err := a.MACSvc.Delete(r.Context(), mac); err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": err.Error()})
		return
	}
	a.DB.Audit(r.Context(), actor, "revoke", mac, "via=api ip="+clientIP(r))
	writeJSON(w, http.StatusOK, map[string]string{"status": "ok"})
}

type apiVoucherGenReq struct {
	Count       int    `json:"count"`
	Days        int    `json:"days"`
	Batch       string `json:"batch,omitempty"`
	Label       string `json:"label,omitempty"`
	ExpiresDays int    `json:"expires_days,omitempty"`
}

// handleAPIVoucherGenerate mints up to 1000 vouchers and returns pretty-formatted codes (POST /api/admin/vouchers/generate).
func (a *App) handleAPIVoucherGenerate(w http.ResponseWriter, r *http.Request, actor string) {
	if r.Method != http.MethodPost {
		writeJSON(w, http.StatusMethodNotAllowed, map[string]string{"error": "POST only"})
		return
	}
	var req apiVoucherGenReq
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "bad json: " + err.Error()})
		return
	}
	if req.Count <= 0 || req.Count > 1000 {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "count must be 1..1000"})
		return
	}
	if req.Days <= 0 {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "days must be > 0"})
		return
	}
	batch, _, codes := a.generateVoucherBatch(r.Context(), req.Count, req.Days, req.Label, strings.TrimSpace(req.Batch), req.ExpiresDays, true)
	a.DB.Audit(r.Context(), actor, "voucher_batch", batch,
		"count="+strconv.Itoa(len(codes))+" days="+strconv.Itoa(req.Days)+" via=api ip="+clientIP(r))
	writeJSON(w, http.StatusOK, map[string]any{
		"batch":   batch,
		"created": len(codes),
		"codes":   codes,
	})
}

type apiVoucherBatchRevokeReq struct {
	Batch string `json:"batch"`
}

// handleAPIVoucherBatchRevoke revokes all unredeemed vouchers in a batch (POST /api/admin/vouchers/batch/revoke).
func (a *App) handleAPIVoucherBatchRevoke(w http.ResponseWriter, r *http.Request, actor string) {
	if r.Method != http.MethodPost {
		writeJSON(w, http.StatusMethodNotAllowed, map[string]string{"error": "POST only"})
		return
	}
	var req apiVoucherBatchRevokeReq
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "bad json: " + err.Error()})
		return
	}
	batch := strings.TrimSpace(req.Batch)
	n, err := a.DB.RevokeVoucherBatch(r.Context(), batch)
	if err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": err.Error()})
		return
	}
	displayBatch := batch
	if displayBatch == "" {
		displayBatch = "(no batch)"
	}
	a.DB.Audit(r.Context(), actor, "voucher_batch_revoke", displayBatch,
		"count="+strconv.Itoa(n)+" via=api ip="+clientIP(r))
	writeJSON(w, http.StatusOK, map[string]any{"revoked": n})
}

type apiUserGrantReq struct {
	UserID int64  `json:"user_id"`
	Days   int    `json:"days"`
	Label  string `json:"label,omitempty"`
}

// handleAPIUserGrant extends every MAC owned by user_id (POST /api/admin/users/grant).
func (a *App) handleAPIUserGrant(w http.ResponseWriter, r *http.Request, actor string) {
	if r.Method != http.MethodPost {
		writeJSON(w, http.StatusMethodNotAllowed, map[string]string{"error": "POST only"})
		return
	}
	var req apiUserGrantReq
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "bad json: " + err.Error()})
		return
	}
	if req.UserID <= 0 {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "user_id required"})
		return
	}
	if req.Days <= 0 {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "days must be > 0"})
		return
	}

	user, err := a.DB.GetUser(r.Context(), req.UserID)
	if err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": err.Error()})
		return
	}
	if user == nil {
		writeJSON(w, http.StatusNotFound, map[string]string{"error": "user not found"})
		return
	}

	ip := clientIP(r)
	uidStr := strconv.FormatInt(req.UserID, 10)
	out, err := a.extendAllUserMACs(r.Context(), actor, req.UserID, req.Days, req.Label, "user-grant",
		"user_id="+uidStr+" ip="+ip, "ip="+ip)
	if err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": err.Error()})
		return
	}

	writeJSON(w, http.StatusOK, map[string]any{
		"user_id":       req.UserID,
		"macs_extended": len(out),
		"macs":          out,
	})
}

// handleAPIOrderGet serves GET /api/admin/orders/get?order_no=... with order row, linked MAC, and audit timeline.
func (a *App) handleAPIOrderGet(w http.ResponseWriter, r *http.Request, _ string) {
	if r.Method != http.MethodGet {
		writeJSON(w, http.StatusMethodNotAllowed, map[string]string{"error": "GET only"})
		return
	}
	orderNo := strings.TrimSpace(r.URL.Query().Get("order_no"))
	if orderNo == "" {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "order_no required"})
		return
	}
	order, err := a.DB.GetOrder(r.Context(), orderNo)
	if err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": err.Error()})
		return
	}
	if order == nil {
		writeJSON(w, http.StatusNotFound, map[string]string{"error": "order not found"})
		return
	}
	mac, _ := a.DB.GetMAC(r.Context(), order.Mac)
	timeline, _ := a.DB.SearchAudit(r.Context(), db.AuditFilter{
		Target: orderNo,
		Limit:  200,
	})
	writeJSON(w, http.StatusOK, map[string]any{
		"order": order,
		"mac":   mac,
		"audit": timeline,
	})
}

// apiSMSLogEntry serializes a persistent sms_log row as JSON.
type apiSMSLogEntry struct {
	ID       int64     `json:"id"`
	SentAt   time.Time `json:"sent_at"`
	Provider string    `json:"provider"`
	Phone    string    `json:"phone"`
	Message  string    `json:"message"`
	Success  bool      `json:"success"`
	ErrorMsg string    `json:"error_msg,omitempty"`
}

// handleAPISMSLog serves GET /api/admin/sms/log (default limit 100, max 1000).
func (a *App) handleAPISMSLog(w http.ResponseWriter, r *http.Request, _ string) {
	if r.Method != http.MethodGet {
		writeJSON(w, http.StatusMethodNotAllowed, map[string]string{"error": "GET only"})
		return
	}
	q := r.URL.Query()
	f := parseSMSLogFilter(q, parseBoundedInt(q.Get("limit"), 100, 1000))
	logs, err := a.DB.SearchSMSLogs(r.Context(), f)
	if err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": err.Error()})
		return
	}
	out := make([]apiSMSLogEntry, 0, len(logs))
	for _, l := range logs {
		out = append(out, apiSMSLogEntry{
			ID: l.ID, SentAt: l.SentAt, Provider: l.Provider,
			Phone: l.Phone, Message: l.Message, Success: l.Success,
			ErrorMsg: l.ErrorMsg,
		})
	}
	writeJSON(w, http.StatusOK, map[string]any{"logs": out, "count": len(out)})
}

type apiWebhookDelivery struct {
	ID         int64     `json:"id"`
	SentAt     time.Time `json:"sent_at"`
	EventType  string    `json:"event_type"`
	MAC        string    `json:"mac,omitempty"`
	Attempt    int       `json:"attempt"`
	StatusCode int       `json:"status_code"`
	Success    bool      `json:"success"`
	DurationMs int64     `json:"duration_ms"`
	ErrorMsg   string    `json:"error_msg,omitempty"`
}

// handleAPIWebhookLog serves GET /api/admin/webhook/log (default limit 100, max 1000).
func (a *App) handleAPIWebhookLog(w http.ResponseWriter, r *http.Request, _ string) {
	if r.Method != http.MethodGet {
		writeJSON(w, http.StatusMethodNotAllowed, map[string]string{"error": "GET only"})
		return
	}
	q := r.URL.Query()
	f := parseWebhookLogFilter(q, parseBoundedInt(q.Get("limit"), 100, 1000))
	logs, err := a.DB.SearchWebhookDeliveries(r.Context(), f)
	if err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": err.Error()})
		return
	}
	out := make([]apiWebhookDelivery, 0, len(logs))
	for _, l := range logs {
		out = append(out, apiWebhookDelivery{
			ID: l.ID, SentAt: l.SentAt, EventType: l.EventType, MAC: l.MAC,
			Attempt: l.Attempt, StatusCode: l.StatusCode, Success: l.Success,
			DurationMs: l.DurationMs, ErrorMsg: l.ErrorMsg,
		})
	}
	writeJSON(w, http.StatusOK, map[string]any{"logs": out, "count": len(out)})
}

// handleAPIOptimizeNow runs `PRAGMA optimize` immediately (POST /api/admin/maintenance/optimize-now).
func (a *App) handleAPIOptimizeNow(w http.ResponseWriter, r *http.Request, actor string) {
	if r.Method != http.MethodPost {
		writeJSON(w, http.StatusMethodNotAllowed, map[string]string{"error": "POST only"})
		return
	}
	ip := clientIP(r)
	ms, err := a.runOptimizeNow(r.Context())
	if err != nil {
		a.DB.Audit(r.Context(), actor, "optimize_now_failed", "",
			"err="+err.Error()+" via=api ip="+ip)
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": err.Error()})
		return
	}
	a.DB.Audit(r.Context(), actor, "optimize_now", "",
		"ms="+strconv.FormatInt(ms, 10)+" via=api ip="+ip)
	writeJSON(w, http.StatusOK, map[string]any{"ms": ms})
}

// handleAPIExpireNow runs an immediate MAC expiry sweep and firewall resync (POST /api/admin/maintenance/expire-now).
func (a *App) handleAPIExpireNow(w http.ResponseWriter, r *http.Request, actor string) {
	if r.Method != http.MethodPost {
		writeJSON(w, http.StatusMethodNotAllowed, map[string]string{"error": "POST only"})
		return
	}
	ip := clientIP(r)
	n, err := a.runExpireNow(r.Context())
	if err != nil {
		a.DB.Audit(r.Context(), actor, "expire_now_failed", "",
			"err="+err.Error()+" via=api ip="+ip)
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": err.Error()})
		return
	}
	a.DB.Audit(r.Context(), actor, "expire_now", "",
		"expired="+strconv.Itoa(n)+" via=api ip="+ip)
	writeJSON(w, http.StatusOK, map[string]any{"expired": n})
}

// handleAPIAuditTrim trims audit_log to security.audit_log_keep (POST /api/admin/maintenance/audit-trim).
func (a *App) handleAPIAuditTrim(w http.ResponseWriter, r *http.Request, actor string) {
	if r.Method != http.MethodPost {
		writeJSON(w, http.StatusMethodNotAllowed, map[string]string{"error": "POST only"})
		return
	}
	ip := clientIP(r)
	keep := a.Cfg.Security.AuditLogRetention()
	if err := a.DB.PurgeAuditLog(r.Context(), keep); err != nil {
		a.DB.Audit(r.Context(), actor, "audit_trim_failed", "",
			"err="+err.Error()+" via=api ip="+ip)
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": err.Error()})
		return
	}
	a.DB.Audit(r.Context(), actor, "audit_trim", "",
		"keep="+strconv.Itoa(keep)+" via=api ip="+ip)
	writeJSON(w, http.StatusOK, map[string]any{"kept": keep})
}

// handleAPIOrderCancelStale marks pending orders older than older_than_hours (default 24, max 720) as failed.
func (a *App) handleAPIOrderCancelStale(w http.ResponseWriter, r *http.Request, actor string) {
	if r.Method != http.MethodPost {
		writeJSON(w, http.StatusMethodNotAllowed, map[string]string{"error": "POST only"})
		return
	}
	var req struct {
		OlderThanHours int `json:"older_than_hours"`
	}
	_ = json.NewDecoder(r.Body).Decode(&req)
	hours := req.OlderThanHours
	if hours <= 0 {
		hours = 24
	}
	if hours > 720 {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "older_than_hours must be <= 720"})
		return
	}
	n, err := a.DB.CancelStalePendingOrders(r.Context(), time.Duration(hours)*time.Hour)
	if err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": err.Error()})
		return
	}
	a.DB.Audit(r.Context(), actor, "orders_cancel_stale", "",
		"count="+strconv.Itoa(n)+" hours="+strconv.Itoa(hours)+" via=api ip="+clientIP(r))
	writeJSON(w, http.StatusOK, map[string]any{"canceled": n})
}

// handleAPIOrderCancel atomically transitions a pending order to failed (POST /api/admin/orders/cancel).
func (a *App) handleAPIOrderCancel(w http.ResponseWriter, r *http.Request, actor string) {
	if r.Method != http.MethodPost {
		writeJSON(w, http.StatusMethodNotAllowed, map[string]string{"error": "POST only"})
		return
	}
	var req struct {
		OrderNo string `json:"order_no"`
	}
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "bad json: " + err.Error()})
		return
	}
	orderNo := strings.TrimSpace(req.OrderNo)
	if orderNo == "" {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "order_no required"})
		return
	}
	o, err := a.DB.CancelPendingOrder(r.Context(), orderNo)
	if err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			writeJSON(w, http.StatusNotFound, map[string]string{"error": "order not found"})
			return
		}
		writeJSON(w, http.StatusConflict, map[string]string{"error": err.Error()})
		return
	}
	a.DB.Audit(r.Context(), actor, "order_canceled", orderNo,
		"via=api ip="+clientIP(r))
	writeJSON(w, http.StatusOK, map[string]any{
		"status":   "canceled",
		"order_no": o.OrderNo,
	})
}

type apiAuditNoteReq struct {
	Note   string `json:"note"`
	Action string `json:"action,omitempty"`
	Target string `json:"target,omitempty"`
}

// handleAPIAuditNote writes an external operator/automation note into audit_log (POST /api/admin/audit/note).
func (a *App) handleAPIAuditNote(w http.ResponseWriter, r *http.Request, actor string) {
	if r.Method != http.MethodPost {
		writeJSON(w, http.StatusMethodNotAllowed, map[string]string{"error": "POST only"})
		return
	}
	var req apiAuditNoteReq
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "bad json: " + err.Error()})
		return
	}
	note := truncateStr(req.Note, 1000)
	if note == "" {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "note required"})
		return
	}
	action := strings.TrimSpace(req.Action)
	if action == "" {
		action = "manual_note"
	} else if action != "manual_note" && !planKeyOK(action) {
		writeJSON(w, http.StatusBadRequest, map[string]string{
			"error": "action must match [A-Za-z0-9_-]{1,32} or be omitted",
			"field": "action",
		})
		return
	}
	target := truncateStr(req.Target, 200)
	a.DB.Audit(r.Context(), actor, action, target, note+" via=api ip="+clientIP(r))
	writeJSON(w, http.StatusOK, map[string]string{"status": "ok"})
}

// handleAPIWebhookTest enqueues a test event onto Notifier (POST /api/admin/webhook/test).
func (a *App) handleAPIWebhookTest(w http.ResponseWriter, r *http.Request, actor string) {
	if r.Method != http.MethodPost {
		writeJSON(w, http.StatusMethodNotAllowed, map[string]string{"error": "POST only"})
		return
	}
	if a.Notifier == nil || a.Cfg.Webhook.URL == "" {
		writeJSON(w, http.StatusServiceUnavailable, map[string]string{"error": "webhook not configured"})
		return
	}
	ip := clientIP(r)
	a.Notifier.Send(notifyTestEvent(actor, ip))
	a.DB.Audit(r.Context(), actor, "webhook_test", "",
		"url="+a.Cfg.Webhook.URL+" via=api ip="+ip)
	writeJSON(w, http.StatusOK, map[string]any{
		"status": "enqueued",
		"url":    a.Cfg.Webhook.URL,
	})
}

type apiUserGrantByPhoneReq struct {
	Phone string `json:"phone"`
	Days  int    `json:"days"`
	Label string `json:"label,omitempty"`
}

// handleAPIUserGrantByPhone resolves a user by phone number and extends all of their MACs (POST /api/admin/users/grant-by-phone).
func (a *App) handleAPIUserGrantByPhone(w http.ResponseWriter, r *http.Request, actor string) {
	if r.Method != http.MethodPost {
		writeJSON(w, http.StatusMethodNotAllowed, map[string]string{"error": "POST only"})
		return
	}
	var req apiUserGrantByPhoneReq
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "bad json: " + err.Error()})
		return
	}
	phone := strings.TrimSpace(req.Phone)
	if !models.ValidPhone(phone) {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid phone"})
		return
	}
	if req.Days <= 0 {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "days must be > 0"})
		return
	}
	user, err := a.DB.GetUserByPhone(r.Context(), phone)
	if err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": err.Error()})
		return
	}
	if user == nil {
		writeJSON(w, http.StatusNotFound, map[string]string{"error": "no user for phone"})
		return
	}

	extra := "phone=" + phone + " ip=" + clientIP(r)
	out, err := a.extendAllUserMACs(r.Context(), actor, user.ID, req.Days, req.Label, "user-grant-by-phone", extra, extra)
	if err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": err.Error()})
		return
	}

	writeJSON(w, http.StatusOK, map[string]any{
		"user_id":       user.ID,
		"phone":         user.Phone,
		"macs_extended": len(out),
		"macs":          out,
	})
}

type apiPlan struct {
	Key        string     `json:"key"`
	Label      string     `json:"label"`
	Days       int        `json:"days"`
	PriceCents int        `json:"price_cents"`
	SortOrder  int        `json:"sort_order"`
	Enabled    bool       `json:"enabled"`
	UpdatedAt  *time.Time `json:"updated_at,omitempty"`
}

// handleAPIPlanList serves GET /api/admin/plans with merged DB and config plans.
func (a *App) handleAPIPlanList(w http.ResponseWriter, r *http.Request, _ string) {
	if r.Method != http.MethodGet {
		writeJSON(w, http.StatusMethodNotAllowed, map[string]string{"error": "GET only"})
		return
	}
	plans := a.activePlans(r.Context())
	out := make([]apiPlan, 0, len(plans))
	for _, p := range plans {
		ap := apiPlan{
			Key: p.Key, Label: p.Label, Days: p.Days, PriceCents: p.PriceCents,
			SortOrder: p.SortOrder, Enabled: p.Enabled,
		}
		if !p.UpdatedAt.IsZero() {
			t := p.UpdatedAt
			ap.UpdatedAt = &t
		}
		out = append(out, ap)
	}
	writeJSON(w, http.StatusOK, map[string]any{"plans": out})
}

// handleAPIPlanSave validates and upserts a plan override (POST /api/admin/plans/save).
func (a *App) handleAPIPlanSave(w http.ResponseWriter, r *http.Request, actor string) {
	if r.Method != http.MethodPost {
		writeJSON(w, http.StatusMethodNotAllowed, map[string]string{"error": "POST only"})
		return
	}
	var req apiPlan
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "bad json: " + err.Error()})
		return
	}
	key := strings.TrimSpace(req.Key)
	label := strings.TrimSpace(req.Label)
	if _, apiErr, field := validatePlanInput(key, label, req.Days, req.PriceCents); apiErr != "" {
		resp := map[string]string{"error": apiErr}
		if field != "" {
			resp["field"] = field
		}
		writeJSON(w, http.StatusBadRequest, resp)
		return
	}
	p := models.Plan{
		Key: key, Label: label, Days: req.Days, PriceCents: req.PriceCents,
		SortOrder: req.SortOrder, Enabled: req.Enabled,
	}
	if err := a.DB.UpsertPlan(r.Context(), p); err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": err.Error()})
		return
	}
	a.DB.Audit(r.Context(), actor, "plan_save", key, "label="+label+" via=api ip="+clientIP(r))
	writeJSON(w, http.StatusOK, map[string]string{"status": "ok"})
}

// handleAPIPlanDelete deletes a DB plan override (POST /api/admin/plans/delete).
func (a *App) handleAPIPlanDelete(w http.ResponseWriter, r *http.Request, actor string) {
	if r.Method != http.MethodPost {
		writeJSON(w, http.StatusMethodNotAllowed, map[string]string{"error": "POST only"})
		return
	}
	var req struct {
		Key string `json:"key"`
	}
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "bad json: " + err.Error()})
		return
	}
	key := strings.TrimSpace(req.Key)
	if key == "" {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "key required"})
		return
	}
	if err := a.DB.DeletePlan(r.Context(), key); err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": err.Error()})
		return
	}
	a.DB.Audit(r.Context(), actor, "plan_delete", key, "via=api ip="+clientIP(r))
	writeJSON(w, http.StatusOK, map[string]string{"status": "ok"})
}

func itoaSmall(n int) string {
	return strconv.Itoa(n)
}
