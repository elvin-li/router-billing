package pay

import (
	"context"
	"crypto"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"sort"
	"strings"
	"time"
)

// Alipay implements Face-to-Face Pay (alipay.trade.precreate / query / notify).
type Alipay struct {
	AppID      string
	PrivKey    *rsa.PrivateKey
	AliPubKey  *rsa.PublicKey
	NotifyURL  string
	Gateway    string
	HTTPClient *http.Client
}

func NewAlipay(appID, privKeyPath, alipayPubKeyPath, notifyURL, gateway string) (*Alipay, error) {
	pk, err := loadRSAPrivateKey(privKeyPath)
	if err != nil {
		return nil, fmt.Errorf("alipay: load private key: %w", err)
	}
	pub, err := loadRSAPublicKey(alipayPubKeyPath)
	if err != nil {
		return nil, fmt.Errorf("alipay: load public key: %w", err)
	}
	if gateway == "" {
		gateway = "https://openapi.alipay.com/gateway.do"
	}
	return &Alipay{
		AppID:      appID,
		PrivKey:    pk,
		AliPubKey:  pub,
		NotifyURL:  notifyURL,
		Gateway:    gateway,
		HTTPClient: &http.Client{Timeout: 15 * time.Second},
	}, nil
}

type alipayPrecreateBiz struct {
	OutTradeNo  string `json:"out_trade_no"`
	TotalAmount string `json:"total_amount"`
	Subject     string `json:"subject"`
}

type alipayQueryBiz struct {
	OutTradeNo string `json:"out_trade_no"`
}

// Precreate creates an Alipay precreate order and returns its QR payload.
func (a *Alipay) Precreate(ctx context.Context, outTradeNo, subject string, totalCents int) (*PrecreateResult, error) {
	biz := alipayPrecreateBiz{
		OutTradeNo:  outTradeNo,
		TotalAmount: fmt.Sprintf("%d.%02d", totalCents/100, totalCents%100),
		Subject:     subject,
	}
	body, status, err := a.postGateway(ctx, "alipay.trade.precreate", biz, a.NotifyURL)
	if err != nil {
		return nil, err
	}
	if status/100 != 2 {
		return nil, fmt.Errorf("alipay precreate: http %d: %s", status, string(body))
	}

	var wrap struct {
		Resp struct {
			Code   string `json:"code"`
			Msg    string `json:"msg"`
			QRCode string `json:"qr_code"`
			SubMsg string `json:"sub_msg"`
		} `json:"alipay_trade_precreate_response"`
	}
	if err := json.Unmarshal(body, &wrap); err != nil {
		return nil, fmt.Errorf("alipay precreate: parse: %w; body=%s", err, string(body))
	}
	if wrap.Resp.Code != "10000" {
		return nil, fmt.Errorf("alipay precreate: %s/%s/%s", wrap.Resp.Code, wrap.Resp.Msg, wrap.Resp.SubMsg)
	}
	if wrap.Resp.QRCode == "" {
		return nil, fmt.Errorf("alipay precreate: empty qr_code")
	}
	return &PrecreateResult{QRCode: wrap.Resp.QRCode}, nil
}

// Query polls alipay.trade.query and reports whether outTradeNo is paid.
func (a *Alipay) Query(ctx context.Context, outTradeNo string) (*PaidNotice, bool, error) {
	body, status, err := a.postGateway(ctx, "alipay.trade.query", alipayQueryBiz{OutTradeNo: outTradeNo}, "")
	if err != nil {
		return nil, false, err
	}
	if status/100 != 2 {
		return nil, false, fmt.Errorf("alipay query: http %d: %s", status, string(body))
	}

	var wrap struct {
		Resp struct {
			Code        string `json:"code"`
			Msg         string `json:"msg"`
			SubCode     string `json:"sub_code"`
			SubMsg      string `json:"sub_msg"`
			OutTradeNo  string `json:"out_trade_no"`
			TradeNo     string `json:"trade_no"`
			TradeStatus string `json:"trade_status"`
		} `json:"alipay_trade_query_response"`
	}
	if err := json.Unmarshal(body, &wrap); err != nil {
		return nil, false, fmt.Errorf("alipay query: parse: %w; body=%s", err, string(body))
	}
	r := wrap.Resp
	if r.Code != "10000" {
		// ACQ.TRADE_NOT_EXIST indicates the buyer has not scanned the QR code yet.
		if r.SubCode == "ACQ.TRADE_NOT_EXIST" {
			return nil, false, nil
		}
		return nil, false, fmt.Errorf("alipay query: %s/%s/%s", r.Code, r.Msg, r.SubMsg)
	}
	if r.TradeStatus != "TRADE_SUCCESS" && r.TradeStatus != "TRADE_FINISHED" {
		return nil, false, nil
	}
	return &PaidNotice{
		OrderNo:  r.OutTradeNo,
		TradeNo:  r.TradeNo,
		Provider: "alipay",
	}, true, nil
}

func (a *Alipay) postGateway(ctx context.Context, method string, biz any, notifyURL string) ([]byte, int, error) {
	bizContent, err := json.Marshal(biz)
	if err != nil {
		return nil, 0, err
	}
	form := url.Values{
		"app_id":      {a.AppID},
		"method":      {method},
		"format":      {"JSON"},
		"charset":     {"utf-8"},
		"sign_type":   {"RSA2"},
		"timestamp":   {time.Now().Format("2006-01-02 15:04:05")},
		"version":     {"1.0"},
		"biz_content": {string(bizContent)},
	}
	if notifyURL != "" {
		form.Set("notify_url", notifyURL)
	}
	sig, err := a.signValues(form)
	if err != nil {
		return nil, 0, err
	}
	form.Set("sign", sig)

	req, err := http.NewRequestWithContext(ctx, http.MethodPost, a.Gateway, strings.NewReader(form.Encode()))
	if err != nil {
		return nil, 0, err
	}
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded;charset=utf-8")
	resp, err := a.HTTPClient.Do(req)
	if err != nil {
		return nil, 0, err
	}
	defer resp.Body.Close()
	body, err := readLimitedBody(resp.Body, 64<<10)
	if err != nil {
		return nil, 0, err
	}
	return body, resp.StatusCode, nil
}

// DecodeNotify validates the form-encoded notification and returns the paid notice.
func (a *Alipay) DecodeNotify(form url.Values) (*PaidNotice, error) {
	sign := form.Get("sign")
	signType := form.Get("sign_type")
	if sign == "" {
		return nil, fmt.Errorf("%w: missing sign", ErrInvalidPayload)
	}
	if signType != "" && signType != "RSA2" {
		return nil, fmt.Errorf("%w: unsupported sign_type %q", ErrInvalidPayload, signType)
	}
	keys := make([]string, 0, len(form))
	for k := range form {
		if k == "sign" || k == "sign_type" {
			continue
		}
		keys = append(keys, k)
	}
	sort.Strings(keys)
	h := sha256.New()
	var sep [1]byte
	for i, k := range keys {
		if i > 0 {
			sep[0] = '&'
			_, _ = h.Write(sep[:])
		}
		_, _ = io.WriteString(h, k)
		sep[0] = '='
		_, _ = h.Write(sep[:])
		_, _ = io.WriteString(h, form.Get(k))
	}
	sigBytes, err := base64.StdEncoding.DecodeString(sign)
	if err != nil {
		return nil, fmt.Errorf("%w: sign base64: %v", ErrInvalidPayload, err)
	}
	var sum [sha256.Size]byte
	h.Sum(sum[:0])
	if err := rsa.VerifyPKCS1v15(a.AliPubKey, crypto.SHA256, sum[:], sigBytes); err != nil {
		return nil, fmt.Errorf("%w: %v", ErrBadSignature, err)
	}
	if form.Get("app_id") != a.AppID {
		return nil, fmt.Errorf("%w: app_id mismatch", ErrBadSignature)
	}
	tradeStatus := form.Get("trade_status")
	if tradeStatus != "TRADE_SUCCESS" && tradeStatus != "TRADE_FINISHED" {
		return nil, fmt.Errorf("trade_status=%s", tradeStatus)
	}
	return &PaidNotice{
		OrderNo:  form.Get("out_trade_no"),
		TradeNo:  form.Get("trade_no"),
		Provider: "alipay",
	}, nil
}

// sign builds the RSA2 signature over sorted non-empty "k=v&..." entries.
func (a *Alipay) sign(params map[string]string) (string, error) {
	form := make(url.Values, len(params))
	for k, v := range params {
		if v != "" {
			form.Set(k, v)
		}
	}
	return a.signValues(form)
}

// signValues builds the RSA2 signature over sorted non-empty "k=v&..." entries.
func (a *Alipay) signValues(form url.Values) (string, error) {
	keys := make([]string, 0, len(form))
	for k := range form {
		if k == "sign" || form.Get(k) == "" {
			continue
		}
		keys = append(keys, k)
	}
	sort.Strings(keys)
	h := sha256.New()
	var sep [1]byte
	for i, k := range keys {
		if i > 0 {
			sep[0] = '&'
			_, _ = h.Write(sep[:])
		}
		_, _ = io.WriteString(h, k)
		sep[0] = '='
		_, _ = h.Write(sep[:])
		_, _ = io.WriteString(h, form.Get(k))
	}
	var sum [sha256.Size]byte
	h.Sum(sum[:0])
	sig, err := rsa.SignPKCS1v15(rand.Reader, a.PrivKey, crypto.SHA256, sum[:])
	if err != nil {
		return "", err
	}
	return base64.StdEncoding.EncodeToString(sig), nil
}
