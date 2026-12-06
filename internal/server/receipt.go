package server

import (
	"net/http"

	"router-billing/internal/models"
)

// handleReceipt renders a printable receipt page for a paid order (GET /receipt?order_no=...).
// Order numbers carry a UTC timestamp plus 8 random hex characters, making unauthenticated lookup unguessable.
func (a *App) handleReceipt(w http.ResponseWriter, r *http.Request) {
	orderNo := r.URL.Query().Get("order_no")
	if orderNo == "" {
		http.Error(w, "missing order_no", http.StatusBadRequest)
		return
	}
	o, err := a.DB.GetOrder(r.Context(), orderNo)
	if err != nil || o == nil {
		http.NotFound(w, r)
		return
	}
	if o.Status != models.OrderPaid {
		http.Error(w, "订单尚未完成支付", http.StatusForbidden)
		return
	}
	planLabel := o.Plan
	if p, ok := a.effectivePlans(r.Context())[o.Plan]; ok {
		planLabel = p.Label
	}
	merchant := "WiFi 上网计费服务"
	if a.Cfg.SSIDs.Paid != "" {
		merchant = "WiFi: " + a.Cfg.SSIDs.Paid
	}
	a.render(w, "receipt.html", map[string]any{
		"Order":     o,
		"PlanLabel": planLabel,
		"Merchant":  merchant,
		"AmtYuan":   formatYuan(o.AmountCents),
	})
}
