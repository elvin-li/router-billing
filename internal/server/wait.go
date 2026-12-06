package server

import (
	"net/http"
	"time"

	"router-billing/internal/models"
)

// waitFor registers a one-shot wakeup channel for orderNo; caller must call unwait.
func (a *App) waitFor(orderNo string) chan struct{} {
	ch := make(chan struct{}, 1)
	a.waitMu.Lock()
	a.waiters[orderNo] = append(a.waiters[orderNo], ch)
	a.waitMu.Unlock()
	return ch
}

func (a *App) unwait(orderNo string, ch chan struct{}) {
	a.waitMu.Lock()
	defer a.waitMu.Unlock()
	list := a.waiters[orderNo]
	out := list[:0]
	for _, c := range list {
		if c != ch {
			out = append(out, c)
		}
	}
	for i := len(out); i < len(list); i++ {
		list[i] = nil
	}
	if len(out) == 0 {
		delete(a.waiters, orderNo)
	} else {
		a.waiters[orderNo] = out
	}
}

func (a *App) signalOrder(orderNo string) {
	a.waitMu.Lock()
	chs := a.waiters[orderNo]
	delete(a.waiters, orderNo)
	a.waitMu.Unlock()
	for _, ch := range chs {
		select {
		case ch <- struct{}{}:
		default:
		}
	}
}

// handlePayWait long-polls up to 60s for orderNo to become paid, opportunistically
// querying the payment provider every 5s when no webhook arrives.
func (a *App) handlePayWait(w http.ResponseWriter, r *http.Request) {
	orderNo := r.URL.Query().Get("order_no")
	if orderNo == "" {
		http.Error(w, "missing order_no", http.StatusBadRequest)
		return
	}

	// Register waiter before checking DB so a concurrent finalizeOrder cannot slip in missed.
	ch := a.waitFor(orderNo)
	defer a.unwait(orderNo, ch)

	o, err := a.DB.GetOrder(r.Context(), orderNo)
	if err != nil || o == nil {
		http.Error(w, "not found", http.StatusNotFound)
		return
	}
	if o.Status == models.OrderPaid {
		a.writeOrderStatus(w, r, o)
		return
	}

	timeout := time.NewTimer(60 * time.Second)
	defer timeout.Stop()
	tick := time.NewTicker(5 * time.Second)
	defer tick.Stop()

	for {
		select {
		case <-ch:
			if o2, _ := a.DB.GetOrder(r.Context(), orderNo); o2 != nil && o2.Status == models.OrderPaid {
				a.writeOrderStatus(w, r, o2)
				return
			}
		case <-tick.C:
			o2, _ := a.DB.GetOrder(r.Context(), orderNo)
			if o2 == nil {
				continue
			}
			if o2.Status == models.OrderPaid {
				a.writeOrderStatus(w, r, o2)
				return
			}
			if o2.Status == models.OrderPending && a.shouldQueryNow(o2) && a.queryOrder(r.Context(), *o2) {
				if o3, _ := a.DB.GetOrder(r.Context(), orderNo); o3 != nil && o3.Status == models.OrderPaid {
					a.writeOrderStatus(w, r, o3)
					return
				}
			}
		case <-timeout.C:
			writeJSON(w, http.StatusOK, orderStatusResp{
				OrderNo: orderNo,
				Status:  models.OrderPending,
			})
			return
		case <-r.Context().Done():
			return
		}
	}
}
