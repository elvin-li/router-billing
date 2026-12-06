package server

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"log"
	"net/http"
	"net/url"
	"strings"
	"time"

	"router-billing/internal/models"
	"router-billing/internal/notify"
	"router-billing/internal/pay"
)

type payCreateReq struct {
	MAC      string `json:"mac"`
	Plan     string `json:"plan"`
	Provider string `json:"provider"` // wechat | alipay
}

type payCreateResp struct {
	OrderNo string `json:"order_no"`
	QRCode  string `json:"qr_code"`
	QRPNG   string `json:"qr_png"`
	Amount  string `json:"amount"`
	Plan    string `json:"plan"`
	Days    int    `json:"days"`
}

type orderStatusResp struct {
	OrderNo   string             `json:"order_no"`
	Status    models.OrderStatus `json:"status"`
	MAC       string             `json:"mac,omitempty"`
	ExpiresAt *time.Time         `json:"expires_at,omitempty"`
}

// handlePayCreate handles POST /api/pay/create {mac, plan, provider}.
func (a *App) handlePayCreate(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		http.Error(w, "method", http.StatusMethodNotAllowed)
		return
	}
	if a.payCreateLimiter != nil && !a.payCreateLimiter.allow(clientIP(r)) {
		writeJSON(w, http.StatusTooManyRequests, map[string]string{
			"error": "请求过于频繁，请稍候再试",
		})
		return
	}
	var req payCreateReq
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		http.Error(w, "bad json", http.StatusBadRequest)
		return
	}
	if req.MAC == "" {
		req.MAC = a.detectMAC(r)
	}
	mac, ok := models.NormalizeMAC(req.MAC)
	if !ok {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "无法识别 MAC 地址，请刷新页面或手动输入"})
		return
	}
	plan, ok := a.effectivePlans(r.Context())[req.Plan]
	if !ok {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "未知套餐"})
		return
	}
	method := strings.ToLower(req.Provider)
	switch method {
	case "wechat":
		if a.WeChat == nil {
			writeJSON(w, http.StatusBadRequest, map[string]string{"error": "微信支付未启用"})
			return
		}
	case "alipay":
		if a.Alipay == nil {
			writeJSON(w, http.StatusBadRequest, map[string]string{"error": "支付宝支付未启用"})
			return
		}
	default:
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "未知支付方式"})
		return
	}

	var userID *int64
	if uid := a.currentUserID(r); uid != 0 {
		userID = &uid
	}

	orderNo := newOrderNo()
	order := &models.Order{
		OrderNo:       orderNo,
		Mac:           mac,
		Plan:          req.Plan,
		Days:          plan.Days,
		AmountCents:   plan.PriceCents,
		Status:        models.OrderPending,
		PaymentMethod: method,
		UserID:        userID,
	}
	if err := a.DB.CreateOrder(r.Context(), order); err != nil {
		log.Printf("create order: %v", err)
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": "数据库错误"})
		return
	}

	subject := "路由器上网-" + plan.Label + "-" + mac
	var qrPayload string
	switch method {
	case "wechat":
		res, err := a.WeChat.Precreate(r.Context(), orderNo, subject, plan.PriceCents)
		if err != nil {
			log.Printf("wechat precreate: %v", err)
			writeJSON(w, http.StatusBadGateway, map[string]string{"error": "微信下单失败"})
			return
		}
		qrPayload = res.QRCode
	case "alipay":
		res, err := a.Alipay.Precreate(r.Context(), orderNo, subject, plan.PriceCents)
		if err != nil {
			log.Printf("alipay precreate: %v", err)
			writeJSON(w, http.StatusBadGateway, map[string]string{"error": "支付宝下单失败"})
			return
		}
		qrPayload = res.QRCode
	}

	writeJSON(w, http.StatusOK, payCreateResp{
		OrderNo: orderNo,
		QRCode:  qrPayload,
		QRPNG:   "/api/pay/qr?order_no=" + orderNo + "&payload=" + url.QueryEscape(qrPayload),
		Amount:  formatYuan(plan.PriceCents),
		Plan:    req.Plan,
		Days:    plan.Days,
	})
}

// handlePayStatus handles GET /api/pay/status?order_no=... and opportunistically
// queries the payment provider when the order is pending.
func (a *App) handlePayStatus(w http.ResponseWriter, r *http.Request) {
	orderNo := r.URL.Query().Get("order_no")
	if orderNo == "" {
		http.Error(w, "missing order_no", http.StatusBadRequest)
		return
	}
	o, err := a.DB.GetOrder(r.Context(), orderNo)
	if err != nil {
		http.Error(w, "db", http.StatusInternalServerError)
		return
	}
	if o == nil {
		http.Error(w, "not found", http.StatusNotFound)
		return
	}
	if o.Status == models.OrderPending && a.shouldQueryNow(o) {
		if a.queryOrder(r.Context(), *o) {
			if o2, err := a.DB.GetOrder(r.Context(), orderNo); err == nil && o2 != nil {
				o = o2
			}
		}
	}
	a.writeOrderStatus(w, r, o)
}

func (a *App) writeOrderStatus(w http.ResponseWriter, r *http.Request, o *models.Order) {
	resp := orderStatusResp{
		OrderNo: o.OrderNo,
		Status:  o.Status,
		MAC:     o.Mac,
	}
	if o.Status == models.OrderPaid {
		if mm, _ := a.DB.GetMAC(r.Context(), o.Mac); mm != nil {
			t := mm.ExpiresAt
			resp.ExpiresAt = &t
		}
	}
	writeJSON(w, http.StatusOK, resp)
}

func (a *App) shouldQueryNow(o *models.Order) bool {
	if o.LastQueriedAt == nil {
		return true
	}
	return time.Since(*o.LastQueriedAt) > 2*time.Second
}

// queryOrder queries the upstream PSP and finalizes the order if paid.
// Returns true when the order transitioned to paid.
func (a *App) queryOrder(ctx context.Context, o models.Order) bool {
	switch o.PaymentMethod {
	case "wechat":
		if a.WeChat == nil {
			return false
		}
	case "alipay":
		if a.Alipay == nil {
			return false
		}
	default:
		return false
	}
	_ = a.DB.MarkOrderQueried(ctx, o.OrderNo)

	var (
		notice *pay.PaidNotice
		paid   bool
		err    error
	)
	if o.PaymentMethod == "wechat" {
		notice, paid, err = a.WeChat.Query(ctx, o.OrderNo)
	} else {
		notice, paid, err = a.Alipay.Query(ctx, o.OrderNo)
	}
	if err != nil {
		log.Printf("pay-query %s/%s: %v", o.PaymentMethod, o.OrderNo, err)
		return false
	}
	if !paid {
		return false
	}
	if err := a.finalizeOrder(ctx, notice.OrderNo, notice.TradeNo); err != nil {
		log.Printf("pay-query finalize %s: %v", notice.OrderNo, err)
		return false
	}
	return true
}

// PollPendingOrders periodically queries upstream payment status for pending orders.
func (a *App) PollPendingOrders(ctx context.Context, interval time.Duration) {
	if interval <= 0 {
		interval = 4 * time.Second
	}
	t := time.NewTicker(interval)
	defer t.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-t.C:
			a.pollOnce(ctx)
		}
	}
}

func (a *App) pollOnce(ctx context.Context) {
	orders, err := a.DB.ListPendingOrdersToPoll(ctx, 3*time.Second, 30*time.Minute, 50)
	if err != nil {
		log.Printf("pay-poll: list: %v", err)
		return
	}
	for _, o := range orders {
		a.queryOrder(ctx, o)
	}
}

// handleNotifyWeChat processes POST /notify/wx callbacks.
func (a *App) handleNotifyWeChat(w http.ResponseWriter, r *http.Request) {
	if a.WeChat == nil {
		http.Error(w, "disabled", http.StatusServiceUnavailable)
		return
	}
	body, err := io.ReadAll(io.LimitReader(r.Body, 64*1024))
	if err != nil {
		http.Error(w, "read", http.StatusBadRequest)
		return
	}
	// Verify Wechatpay-Signature first; soft-fail to AES-GCM body authentication if cert fetch fails.
	if err := a.WeChat.VerifyNotifyHeaders(r.Context(), r.Header, body); err != nil {
		log.Printf("wechat notify header verify failed (still trying AES-GCM): %v", err)
	}
	notice, err := a.WeChat.DecodeNotify(body)
	if err != nil {
		log.Printf("wechat notify decode: %v", err)
		writeJSON(w, http.StatusBadRequest, map[string]string{"code": "FAIL", "message": err.Error()})
		return
	}
	if err := a.finalizeOrder(r.Context(), notice.OrderNo, notice.TradeNo); err != nil {
		log.Printf("wechat finalize %s: %v", notice.OrderNo, err)
		writeJSON(w, http.StatusInternalServerError, map[string]string{"code": "FAIL", "message": err.Error()})
		return
	}
	writeJSON(w, http.StatusOK, map[string]string{"code": "SUCCESS"})
}

// handleNotifyAlipay processes POST /notify/ali callbacks.
func (a *App) handleNotifyAlipay(w http.ResponseWriter, r *http.Request) {
	if a.Alipay == nil {
		http.Error(w, "disabled", http.StatusServiceUnavailable)
		return
	}
	if err := r.ParseForm(); err != nil {
		http.Error(w, "form", http.StatusBadRequest)
		return
	}
	notice, err := a.Alipay.DecodeNotify(r.PostForm)
	if err != nil {
		log.Printf("alipay notify decode: %v", err)
		_, _ = w.Write([]byte("failure"))
		return
	}
	if err := a.finalizeOrder(r.Context(), notice.OrderNo, notice.TradeNo); err != nil {
		log.Printf("alipay finalize %s: %v", notice.OrderNo, err)
		_, _ = w.Write([]byte("failure"))
		return
	}
	_, _ = w.Write([]byte("success"))
}

// finalizeOrder idempotently marks the order paid and grants MAC access.
func (a *App) finalizeOrder(ctx context.Context, orderNo, tradeNo string) error {
	a.pollMu.Lock()
	defer a.pollMu.Unlock()

	transitioned, order, err := a.DB.MarkOrderPaid(ctx, orderNo, tradeNo)
	if err != nil {
		return err
	}
	if !transitioned {
		return nil
	}
	if err := a.MACSvc.GrantFromOrder(ctx, order); err != nil {
		return err
	}
	a.signalOrder(orderNo)
	a.DB.Audit(ctx, "webhook:"+order.PaymentMethod, "pay", order.Mac,
		fmt.Sprintf("order=%s amount=%d", order.OrderNo, order.AmountCents))
	uid := int64(0)
	if order.UserID != nil {
		uid = *order.UserID
	}
	a.Notifier.Send(notify.Event{
		Type:    "pay",
		Actor:   order.PaymentMethod,
		MAC:     order.Mac,
		UserID:  uid,
		Amount:  order.AmountCents,
		Days:    order.Days,
		OrderNo: order.OrderNo,
	})
	return nil
}

func newOrderNo() string {
	return "B" + time.Now().UTC().Format("20060102150405") + randomToken(4)
}
