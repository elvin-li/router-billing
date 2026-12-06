package server

import (
	"bytes"
	"context"
	"encoding/json"
	"log"
	"net"
	"net/http"
	"strings"
	"time"

	"router-billing/internal/arp"
	"router-billing/internal/models"
)

type portalData struct {
	MAC        string
	DetectedOK bool
	Plans      []planView
	WeChatOn   bool
	AlipayOn   bool
	LoggedIn   bool
}

type planView struct {
	Key   string
	Label string
	Days  int
	Yuan  string
}

func (a *App) handlePortal(w http.ResponseWriter, r *http.Request) {
	var mac string
	// Explicit ?mac=XX:XX (e.g. renewal link from /user/me) skips ARP lookup.
	if q := r.URL.Query().Get("mac"); q != "" {
		if norm, ok := models.NormalizeMAC(q); ok {
			mac = norm
		}
	}
	if mac == "" {
		mac = a.detectMAC(r)
	}
	data := portalData{
		MAC:        mac,
		DetectedOK: mac != "",
		Plans:      a.planViews(r.Context()),
		WeChatOn:   a.WeChat != nil,
		AlipayOn:   a.Alipay != nil,
		LoggedIn:   a.currentUserID(r) != 0,
	}
	a.render(w, "portal.html", data)
}

func (a *App) planViews(ctx context.Context) []planView {
	plans := a.effectivePlans(ctx)
	keys := sortedPlanKeys(plans)
	out := make([]planView, 0, len(keys))
	for _, k := range keys {
		p := plans[k]
		out = append(out, planView{
			Key:   k,
			Label: p.Label,
			Days:  p.Days,
			Yuan:  formatYuan(p.PriceCents),
		})
	}
	return out
}

// detectMAC resolves the remote client IP to a MAC address via the neighbor table.
func (a *App) detectMAC(r *http.Request) string {
	host, _, err := net.SplitHostPort(r.RemoteAddr)
	if err != nil {
		host = r.RemoteAddr
	}
	if host == "" || strings.HasPrefix(host, "127.") || host == "::1" {
		return ""
	}
	if mac, ok := a.arpLookup.get(host, time.Now().UnixNano()); ok {
		return mac
	}
	mac, err := arp.Lookup(r.Context(), host)
	if err != nil {
		log.Printf("arp lookup for %s: %v", host, err)
		return ""
	}
	a.arpLookup.put(host, mac, 3*time.Second)
	return mac
}

// handleMe returns the caller's detected MAC and active subscription expiry.
func (a *App) handleMe(w http.ResponseWriter, r *http.Request) {
	mac := a.detectMAC(r)
	resp := map[string]any{"mac": mac}
	if mac != "" {
		m, err := a.DB.GetMAC(r.Context(), mac)
		if err == nil && m != nil && m.Status == models.MACActive && m.ExpiresAt.After(time.Now()) {
			resp["expires_at"] = m.ExpiresAt
			resp["active"] = true
		} else {
			resp["active"] = false
		}
	}
	writeJSON(w, http.StatusOK, resp)
}

// handlePaySuccess renders the post-payment confirmation page.
func (a *App) handlePaySuccess(w http.ResponseWriter, r *http.Request) {
	mac := r.URL.Query().Get("mac")
	if mac == "" {
		mac = a.detectMAC(r)
	}
	var m *models.MAC
	var receiptOrderNo string
	if mac != "" {
		m, _ = a.DB.GetMAC(r.Context(), mac)
		if orders, _ := a.DB.SearchOrders(r.Context(), mac, string(models.OrderPaid), 5); len(orders) > 0 {
			for _, o := range orders {
				if o.Mac == mac {
					receiptOrderNo = o.OrderNo
					break
				}
			}
		}
	}
	a.render(w, "success.html", map[string]any{
		"MAC":            mac,
		"Row":            m,
		"ReceiptOrderNo": receiptOrderNo,
	})
}

// handlePayQR renders the payment QR code as a PNG image.
func (a *App) handlePayQR(w http.ResponseWriter, r *http.Request) {
	q := r.URL.Query()
	orderNo := q.Get("order_no")
	if orderNo == "" {
		http.Error(w, "missing order_no", http.StatusBadRequest)
		return
	}
	o, err := a.DB.GetOrder(r.Context(), orderNo)
	if err != nil || o == nil {
		http.Error(w, "order not found", http.StatusNotFound)
		return
	}
	payload := q.Get("payload")
	if payload == "" {
		http.Error(w, "missing payload", http.StatusBadRequest)
		return
	}
	writeQRPNG(w, payload, "no-store", "qr encode: ")
}

func (a *App) render(w http.ResponseWriter, name string, data any) {
	buf := renderBufPool.Get().(*bytes.Buffer)
	buf.Reset()
	defer func() {
		if buf.Cap() <= 64*1024 {
			renderBufPool.Put(buf)
		}
	}()
	if err := a.tpl.ExecuteTemplate(buf, name, data); err != nil {
		log.Printf("render %s: %v", name, err)
		http.Error(w, "internal", http.StatusInternalServerError)
		return
	}
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.Header().Set("Cache-Control", "no-store")
	_, _ = w.Write(buf.Bytes())
}

func writeJSON(w http.ResponseWriter, code int, body any) {
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.WriteHeader(code)
	_ = json.NewEncoder(w).Encode(body)
}
