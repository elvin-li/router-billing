package server

import (
	"bytes"
	"context"
	"encoding/csv"
	"fmt"
	"log"
	"net/http"
	"net/url"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"

	"rsc.io/qr"

	"router-billing/internal/arp"
	"router-billing/internal/config"
	"router-billing/internal/db"
	"router-billing/internal/dnsmasq"
	"router-billing/internal/models"
	"router-billing/internal/voucher"
)

var renderBufPool = sync.Pool{
	New: func() any { return new(bytes.Buffer) },
}

const hexUpper = "0123456789ABCDEF"

// writeQRPNG encodes payload as a QR PNG response with the given Cache-Control header.
func writeQRPNG(w http.ResponseWriter, payload, cacheControl, errPrefix string) {
	code, err := qr.Encode(payload, qr.M)
	if err != nil {
		http.Error(w, errPrefix+err.Error(), http.StatusInternalServerError)
		return
	}
	w.Header().Set("Content-Type", "image/png")
	w.Header().Set("Cache-Control", cacheControl)
	_, _ = w.Write(code.PNG())
}

// serveSSE streams Server-Sent Events on interval with periodic keepalive comments.
func serveSSE(w http.ResponseWriter, r *http.Request, event string, interval time.Duration, build func(context.Context) ([]byte, error)) {
	flusher, ok := w.(http.Flusher)
	if !ok {
		http.Error(w, "streaming unsupported", http.StatusInternalServerError)
		return
	}
	w.Header().Set("Content-Type", "text/event-stream")
	w.Header().Set("Cache-Control", "no-cache")
	w.Header().Set("Connection", "keep-alive")
	w.Header().Set("X-Accel-Buffering", "no")

	send := func() {
		buf, err := build(r.Context())
		if err != nil {
			return
		}
		_, _ = fmt.Fprintf(w, "event: %s\ndata: %s\n\n", event, buf)
		flusher.Flush()
	}

	send()

	t := time.NewTicker(interval)
	defer t.Stop()
	hb := time.NewTicker(25 * time.Second)
	defer hb.Stop()

	for {
		select {
		case <-r.Context().Done():
			return
		case <-t.C:
			send()
		case <-hb.C:
			_, _ = w.Write([]byte(": heartbeat\n\n"))
			flusher.Flush()
		}
	}
}

type attemptEntry struct {
	count     int
	expiresAt int64
}

// attemptTracker bounds per-token verification attempts with automatic TTL expiry.
type attemptTracker struct {
	mu  sync.Mutex
	m   map[string]attemptEntry
	ttl time.Duration
}

func newAttemptTracker(ttl time.Duration) *attemptTracker {
	return &attemptTracker{m: make(map[string]attemptEntry), ttl: ttl}
}

func (t *attemptTracker) next(token string) int {
	now := time.Now().UnixNano()
	t.mu.Lock()
	defer t.mu.Unlock()
	e := t.m[token]
	if e.expiresAt != 0 && now > e.expiresAt {
		e = attemptEntry{}
	}
	e.count++
	e.expiresAt = now + int64(t.ttl)
	t.m[token] = e
	if len(t.m) > 256 {
		t.sweepLocked(now)
	}
	return e.count
}

func (t *attemptTracker) reset(token string) {
	t.mu.Lock()
	delete(t.m, token)
	t.mu.Unlock()
}

func (t *attemptTracker) sweep(now int64) {
	t.mu.Lock()
	t.sweepLocked(now)
	t.mu.Unlock()
}

func (t *attemptTracker) sweepLocked(now int64) {
	for k, v := range t.m {
		if now > v.expiresAt {
			delete(t.m, k)
		}
	}
}

type arpCacheEntry struct {
	mac       string
	expiresAt int64
}

// arpCache caches positive IP-to-MAC lookups briefly to coalesce burst portal requests.
type arpCache struct {
	mu sync.Mutex
	m  map[string]arpCacheEntry
}

func (c *arpCache) get(ip string, now int64) (string, bool) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.m == nil {
		return "", false
	}
	e, ok := c.m[ip]
	if !ok {
		return "", false
	}
	if now > e.expiresAt {
		delete(c.m, ip)
		return "", false
	}
	return e.mac, true
}

func (c *arpCache) put(ip, mac string, ttl time.Duration) {
	if mac == "" {
		return
	}
	now := time.Now().UnixNano()
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.m == nil {
		c.m = make(map[string]arpCacheEntry)
	}
	if len(c.m) >= 512 {
		for k, v := range c.m {
			if now > v.expiresAt {
				delete(c.m, k)
			}
		}
		if len(c.m) >= 512 {
			for k := range c.m {
				delete(c.m, k)
				break
			}
		}
	}
	c.m[ip] = arpCacheEntry{mac: mac, expiresAt: now + int64(ttl)}
}

func formatYuan(cents int) string {
	if cents < 0 {
		return fmt.Sprintf("%d.%02d", cents/100, cents%100)
	}
	return strconv.Itoa(cents/100) + "." + twoDigits(cents%100)
}

func twoDigits(n int) string {
	if n >= 0 && n < 10 {
		return "0" + strconv.Itoa(n)
	}
	return strconv.Itoa(n)
}

func formatTime(t time.Time) string {
	if t.IsZero() {
		return ""
	}
	return t.Local().Format("2006-01-02 15:04")
}

func parseBoundedInt(s string, def, max int) int {
	if s == "" {
		return def
	}
	if n, err := strconv.Atoi(s); err == nil && n > 0 && n <= max {
		return n
	}
	return def
}

func queryFirstMap(q url.Values) map[string]string {
	out := make(map[string]string, len(q))
	for k, vals := range q {
		if len(vals) > 0 {
			out[k] = vals[0]
		}
	}
	return out
}

func truncateStr(s string, max int) string {
	s = strings.TrimSpace(s)
	if len(s) > max {
		return s[:max]
	}
	return s
}

func bool01(b bool) string {
	if b {
		return "1"
	}
	return "0"
}

func cookieValue(r *http.Request, name string) string {
	if c, err := r.Cookie(name); err == nil && c != nil {
		return c.Value
	}
	return ""
}

func startCSV(w http.ResponseWriter, filename string, header []string) *csv.Writer {
	w.Header().Set("Content-Type", "text/csv; charset=utf-8")
	w.Header().Set("Content-Disposition", `attachment; filename="`+filename+`"`)
	cw := csv.NewWriter(w)
	_ = cw.Write(header)
	return cw
}

func attentionMap(att db.AttentionCounts) map[string]int {
	return map[string]int{
		"expiring_soon":        att.ExpiringSoon,
		"stale_pending":        att.StalePending,
		"suspended_users":      att.SuspendedUsers,
		"failed_today":         att.FailedToday,
		"sms_failures_24h":     att.SMSFailures24h,
		"webhook_failures_24h": att.WebhookFailures24h,
	}
}

func voucherStatus(v models.Voucher, now time.Time) string {
	switch {
	case v.Revoked:
		return "revoked"
	case v.RedeemedAt != nil:
		return "redeemed"
	case v.ExpiresAt != nil && v.ExpiresAt.Before(now):
		return "expired"
	default:
		return "unused"
	}
}

func sortedPlanKeys(plans map[string]config.Plan) []string {
	keys := make([]string, 0, len(plans))
	for k := range plans {
		keys = append(keys, k)
	}
	sort.SliceStable(keys, func(i, j int) bool {
		return plans[keys[i]].Days < plans[keys[j]].Days
	})
	return keys
}

func (a *App) smsAvailable() bool {
	return a.SMS != nil && a.SMS.Available()
}

func (a *App) smsProviderName() string {
	if a.SMS == nil {
		return "none"
	}
	return a.SMS.Name()
}

func (a *App) generateVoucherBatch(ctx context.Context, count, days int, label, batch string, expiresDays int, collectPretty bool) (string, int, []string) {
	if batch == "" {
		batch = "B" + time.Now().UTC().Format("20060102-150405")
	}
	var expires *time.Time
	if expiresDays > 0 {
		t := time.Now().UTC().AddDate(0, 0, expiresDays)
		expires = &t
	}
	var codes []string
	if collectPretty {
		codes = make([]string, 0, count)
	}
	created := 0
	for i := 0; i < count; i++ {
		for try := 0; try < 3; try++ {
			code, err := voucher.New()
			if err != nil {
				log.Printf("voucher gen: %v", err)
				break
			}
			if _, err := a.DB.CreateVoucher(ctx, code, days, label, batch, expires); err != nil {
				if strings.Contains(strings.ToLower(err.Error()), "unique") {
					continue
				}
				log.Printf("voucher insert: %v", err)
				break
			}
			created++
			if collectPretty {
				codes = append(codes, voucher.Pretty(code))
			}
			break
		}
	}
	return batch, created, codes
}

func (a *App) queryFilteredMACs(ctx context.Context, qSearch, statusFilter string, userID int64, searchLimit, listCap int) ([]models.MAC, error) {
	if userID > 0 {
		macs, err := a.DB.ListMACsForUser(ctx, userID)
		if err != nil {
			return nil, err
		}
		if qSearch != "" || statusFilter != "" {
			filtered := macs[:0]
			for _, m := range macs {
				if statusFilter != "" && string(m.Status) != statusFilter {
					continue
				}
				if qSearch != "" && !strings.Contains(m.Mac, qSearch) && !strings.Contains(m.Label, qSearch) {
					continue
				}
				filtered = append(filtered, m)
			}
			macs = filtered
		}
		if listCap > 0 && len(macs) > listCap {
			macs = macs[:listCap]
		}
		return macs, nil
	}
	if qSearch != "" || statusFilter != "" {
		return a.DB.SearchMACs(ctx, qSearch, statusFilter, searchLimit)
	}
	macs, err := a.DB.ListMACs(ctx)
	if err != nil {
		return nil, err
	}
	if listCap > 0 && len(macs) > listCap {
		macs = macs[:listCap]
	}
	return macs, nil
}

func filterUsers(users []models.User, suspendedFilter, totpFilter string) []models.User {
	if suspendedFilter == "" && totpFilter == "" {
		return users
	}
	filtered := users[:0]
	for _, u := range users {
		if suspendedFilter == "1" && !u.Suspended {
			continue
		}
		if suspendedFilter == "0" && u.Suspended {
			continue
		}
		if totpFilter == "1" && u.TOTPSecret == "" {
			continue
		}
		if totpFilter == "0" && u.TOTPSecret != "" {
			continue
		}
		filtered = append(filtered, u)
	}
	return filtered
}

func parseAuditFilter(q url.Values, trim bool, limit int) db.AuditFilter {
	get := q.Get
	if trim {
		get = func(k string) string { return strings.TrimSpace(q.Get(k)) }
	}
	return db.AuditFilter{
		Actor:  get("actor"),
		Action: get("action"),
		Target: get("target"),
		Q:      get("q"),
		Since:  get("since"),
		Until:  get("until"),
		Limit:  limit,
	}
}

func parseSMSLogFilter(q url.Values, limit int) db.SMSLogFilter {
	return db.SMSLogFilter{
		Phone:      strings.TrimSpace(q.Get("phone")),
		OnlyFailed: q.Get("only_failed") == "1",
		Since:      strings.TrimSpace(q.Get("since")),
		Until:      strings.TrimSpace(q.Get("until")),
		Limit:      limit,
	}
}

func parseWebhookLogFilter(q url.Values, limit int) db.WebhookDeliveryFilter {
	return db.WebhookDeliveryFilter{
		EventType:  strings.TrimSpace(q.Get("event_type")),
		MAC:        strings.TrimSpace(q.Get("mac")),
		OnlyFailed: q.Get("only_failed") == "1",
		Since:      strings.TrimSpace(q.Get("since")),
		Until:      strings.TrimSpace(q.Get("until")),
		Limit:      limit,
	}
}

func (a *App) queryOrdersFromValues(ctx context.Context, q url.Values, unfilteredLimit, filteredLimit int) ([]models.Order, error) {
	qStr := strings.TrimSpace(q.Get("q"))
	status := strings.TrimSpace(q.Get("status"))
	since := strings.TrimSpace(q.Get("since"))
	until := strings.TrimSpace(q.Get("until"))
	var userID int64
	if s := strings.TrimSpace(q.Get("user_id")); s != "" {
		if n, err := strconv.ParseInt(s, 10, 64); err == nil && n > 0 {
			userID = n
		}
	}
	if qStr == "" && status == "" && since == "" && until == "" && userID == 0 {
		return a.DB.ListOrders(ctx, unfilteredLimit)
	}
	return a.DB.SearchOrdersFiltered(ctx, db.OrderFilter{
		Q:      qStr,
		Status: status,
		Since:  since,
		Until:  until,
		UserID: userID,
		Limit:  filteredLimit,
	})
}

func (a *App) importOneMAC(ctx context.Context, rawMAC string, days, defaultDays int, label, defaultLabel, notes string) (string, int, bool) {
	mac, ok := models.NormalizeMAC(rawMAC)
	if !ok {
		return "", 0, false
	}
	if days <= 0 {
		days = defaultDays
	}
	label = strings.TrimSpace(label)
	if label == "" {
		label = defaultLabel
	}
	if _, err := a.MACSvc.Extend(ctx, mac, label, days, nil); err != nil {
		log.Printf("mac import %s: %v", mac, err)
		return "", 0, false
	}
	if notes = truncateStr(notes, 1000); notes != "" {
		if err := a.DB.SetMACNotes(ctx, mac, notes); err != nil {
			log.Printf("mac import notes %s: %v", mac, err)
		}
	}
	return mac, days, true
}

type extendedMACSummary struct {
	MAC       string    `json:"mac"`
	ExpiresAt time.Time `json:"expires_at"`
}

func (a *App) extendAllUserMACs(ctx context.Context, actor string, userID int64, days int, label, defaultLabel, macAuditExtra, summaryAuditExtra string) ([]extendedMACSummary, error) {
	macs, err := a.DB.ListMACsForUser(ctx, userID)
	if err != nil {
		return nil, err
	}
	label = strings.TrimSpace(label)
	if label == "" {
		label = defaultLabel
	}
	uidStr := strconv.FormatInt(userID, 10)
	daysStr := strconv.Itoa(days)
	out := make([]extendedMACSummary, 0, len(macs))
	for i := range macs {
		extended, err := a.MACSvc.Extend(ctx, macs[i].Mac, label, days, &userID)
		if err != nil {
			log.Printf("api user grant %d mac=%s: %v", userID, macs[i].Mac, err)
			continue
		}
		a.DB.Audit(ctx, actor, "grant", macs[i].Mac,
			"days="+daysStr+" via=api "+macAuditExtra)
		out = append(out, extendedMACSummary{MAC: extended.Mac, ExpiresAt: extended.ExpiresAt})
	}
	a.DB.Audit(ctx, actor, "user_grant", uidStr,
		"days="+daysStr+" macs="+strconv.Itoa(len(out))+" via=api "+summaryAuditExtra)
	return out, nil
}

func validatePlanInput(key, label string, days, price int) (errCode, apiErr, apiField string) {
	if key == "" || label == "" || days <= 0 || price <= 0 {
		return "invalid_days", "key/label required, days+price_cents must be > 0", ""
	}
	if !planKeyOK(key) {
		return "bad_key", "bad key (must match [A-Za-z0-9_-]{1,32})", "key"
	}
	if len(label) > 64 {
		return "label_too_long", "label too long (max 64)", "label"
	}
	if days > 3650 {
		return "days_too_large", "days too large (max 3650)", "days"
	}
	if price > 10000000 {
		return "price_too_large", "price_cents too large (max 10_000_000)", "price_cents"
	}
	return "", "", ""
}

// collectDevices merges recent sightings, live ARP neighbors, DHCP hostnames,
// firewall counters, and MAC subscription state without N+1 DB queries.
func (a *App) collectDevices(ctx context.Context) []deviceView {
	iface := a.Cfg.PaidIface
	entries, err := arp.ListOnInterface(ctx, iface)
	if err != nil {
		log.Printf("arp list %s: %v", iface, err)
		entries = nil
	}
	sightings, _ := a.DB.ListRecentSightings(ctx, 10*time.Minute)
	total := len(sightings) + len(entries)
	if total == 0 {
		return []deviceView{}
	}

	online := make(map[string]string, len(entries))
	for _, e := range entries {
		online[e.MAC] = e.IP
	}
	hostnames := dnsmasq.HostnameByMAC(dnsmasq.DefaultLeasesPath)
	counters, _ := a.MACSvc.FW.Counters(ctx)
	macRows, _ := a.DB.ListMACs(ctx)
	known := make(map[string]models.MAC, len(macRows))
	for _, m := range macRows {
		known[m.Mac] = m
	}

	seen := make(map[string]struct{}, total)
	devices := make([]deviceView, 0, total)
	now := time.Now()

	add := func(mac, ip, host string, lastSeen time.Time) {
		if _, dup := seen[mac]; dup {
			return
		}
		seen[mac] = struct{}{}
		dv := deviceView{MAC: mac, IP: ip, Hostname: host, LastSeen: lastSeen}
		if onlineIP, ok := online[mac]; ok {
			dv.Online = true
			if dv.IP == "" {
				dv.IP = onlineIP
			}
		}
		if m, ok := known[mac]; ok {
			dv.Known = true
			dv.Label = m.Label
			dv.ExpiresAt = m.ExpiresAt
			dv.Active = m.Status == models.MACActive && m.ExpiresAt.After(now)
		}
		if c, ok := counters[mac]; ok {
			dv.Bytes = c.Bytes
			dv.Packets = c.Packets
		}
		devices = append(devices, dv)
	}

	for _, s := range sightings {
		host := s.Hostname
		if host == "" {
			host = hostnames[s.MAC]
		}
		add(s.MAC, s.LastIP, host, s.LastSeen)
	}
	for _, e := range entries {
		add(e.MAC, e.IP, hostnames[e.MAC], now)
	}
	return devices
}
