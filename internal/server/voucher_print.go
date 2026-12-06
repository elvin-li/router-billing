package server

import (
	"net/http"
	"strconv"
	"time"

	"router-billing/internal/voucher"
)

// handleAdminVouchersPrint renders printable A4 voucher cards (8 per sheet) for usable codes.
func (a *App) handleAdminVouchersPrint(w http.ResponseWriter, r *http.Request) {
	batch := r.URL.Query().Get("batch")
	list, err := a.DB.ListVouchers(r.Context(), batch, 1000)
	if err != nil {
		http.Error(w, "db", http.StatusInternalServerError)
		return
	}
	usable := make([]map[string]string, 0, len(list))
	portal := a.Cfg.PortalBase()
	now := time.Now().UTC()
	for _, v := range list {
		if voucherStatus(v, now) != "unused" {
			continue
		}
		usable = append(usable, map[string]string{
			"Code":   v.Code,
			"Pretty": voucher.Pretty(v.Code),
			"Days":   strconv.Itoa(v.Days),
			"Batch":  v.Batch,
			"QRPath": "/admin/vouchers/print/qr?code=" + v.Code,
		})
	}
	a.render(w, "admin_vouchers_print.html", map[string]any{
		"Vouchers": usable,
		"Batch":    batch,
		"Portal":   portal,
		"Count":    len(usable),
	})
}

// handleAdminVouchersPrintQR returns a QR PNG pointing at /redeem?code=...
func (a *App) handleAdminVouchersPrintQR(w http.ResponseWriter, r *http.Request) {
	code := voucher.Canon(r.URL.Query().Get("code"))
	if code == "" {
		http.Error(w, "missing code", http.StatusBadRequest)
		return
	}
	writeQRPNG(w, a.Cfg.PortalBase()+"/redeem?code="+code, "public, max-age=3600", "qr: ")
}
