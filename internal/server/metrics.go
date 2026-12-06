package server

import (
	"crypto/subtle"
	"net/http"
	"os"
	"strconv"
	"strings"
	"time"
)

// handleMetrics serves Prometheus text metrics at /metrics, gated by metrics_token when configured.
func (a *App) handleMetrics(w http.ResponseWriter, r *http.Request) {
	if tok := a.Cfg.MetricsToken; tok != "" {
		want := "Bearer " + tok
		got := r.Header.Get("Authorization")
		if subtle.ConstantTimeCompare([]byte(got), []byte(want)) != 1 {
			http.Error(w, "unauthorized", http.StatusUnauthorized)
			return
		}
	}

	stats, _ := a.DB.Stats(r.Context())
	fwMACs, _ := a.MACSvc.FW.List(r.Context())
	dbSize := int64(-1)
	if st, err := os.Stat(a.Cfg.DBPath); err == nil {
		dbSize = st.Size()
	}
	uptime := int64(time.Since(a.StartAt).Seconds())

	var b strings.Builder
	b.Grow(1024)
	writeGaugeInt(&b, "router_billing_uptime_seconds", "Process uptime in seconds.", uptime)
	writeGaugeInt(&b, "router_billing_db_size_bytes", "Size of the SQLite file.", dbSize)
	writeGaugeInt(&b, "router_billing_mac_total", "Total MACs known.", int64(stats.Total))
	writeGaugeInt(&b, "router_billing_mac_active", "Active (non-expired) MACs.", int64(stats.Active))
	writeGaugeInt(&b, "router_billing_mac_expired", "Expired/blocked MACs.", int64(stats.Expired))
	writeGaugeInt(&b, "router_billing_users_total", "Registered users.", int64(stats.Users))
	writeGaugeInt(&b, "router_billing_revenue_cents_total", "Cumulative paid order amount in cents.", int64(stats.RevenueCents))
	writeGaugeInt(&b, "router_billing_firewall_set_size", "Number of MACs currently in the nftables set.", int64(len(fwMACs)))

	b.WriteString("# HELP router_billing_provider_enabled 1 if the payment provider is enabled.\n")
	b.WriteString("# TYPE router_billing_provider_enabled gauge\n")
	b.WriteString(`router_billing_provider_enabled{provider="wechat"} `)
	b.WriteString(bool01(a.WeChat != nil))
	b.WriteByte('\n')
	b.WriteString(`router_billing_provider_enabled{provider="alipay"} `)
	b.WriteString(bool01(a.Alipay != nil))
	b.WriteByte('\n')

	w.Header().Set("Content-Type", "text/plain; version=0.0.4; charset=utf-8")
	_, _ = ioWriteString(w, b.String())
}

func writeGaugeInt(b *strings.Builder, name, help string, v int64) {
	b.WriteString("# HELP ")
	b.WriteString(name)
	b.WriteByte(' ')
	b.WriteString(help)
	b.WriteString("\n# TYPE ")
	b.WriteString(name)
	b.WriteString(" gauge\n")
	b.WriteString(name)
	b.WriteByte(' ')
	b.WriteString(strconv.FormatInt(v, 10))
	b.WriteByte('\n')
}

func ioWriteString(w http.ResponseWriter, s string) (int, error) {
	return w.Write([]byte(s))
}
