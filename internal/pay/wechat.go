package pay

import (
	"bytes"
	"context"
	"crypto"
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"io"
	"net/http"
	"strconv"
	"sync"
	"time"
)

// WeChat implements the WeChat Pay v3 Native QR payment flow.
type WeChat struct {
	MchID     string
	AppID     string
	APIv3Key  []byte
	SerialNo  string
	PrivKey   *rsa.PrivateKey
	NotifyURL string

	HTTPClient *http.Client

	aead cipher.AEAD

	// platformCerts caches AES-GCM-decrypted WeChat platform certificates
	// used to verify notify-webhook signatures.
	certMu        sync.Mutex
	platformCerts map[string]*x509.Certificate
	certsFetched  time.Time
}

const wxPayBase = "https://api.mch.weixin.qq.com"

func NewWeChat(mchID, appID, apiV3Key, serialNo, privKeyPath, notifyURL string) (*WeChat, error) {
	pk, err := loadRSAPrivateKey(privKeyPath)
	if err != nil {
		return nil, fmt.Errorf("wechat: load private key: %w", err)
	}
	keyBytes := []byte(apiV3Key)
	var aead cipher.AEAD
	if block, err := aes.NewCipher(keyBytes); err == nil {
		aead, _ = cipher.NewGCM(block)
	}
	return &WeChat{
		MchID:      mchID,
		AppID:      appID,
		APIv3Key:   keyBytes,
		SerialNo:   serialNo,
		PrivKey:    pk,
		NotifyURL:  notifyURL,
		HTTPClient: &http.Client{Timeout: 15 * time.Second},
		aead:       aead,
	}, nil
}

type wxNativeReq struct {
	AppID       string      `json:"appid"`
	MchID       string      `json:"mchid"`
	Description string      `json:"description"`
	OutTradeNo  string      `json:"out_trade_no"`
	NotifyURL   string      `json:"notify_url"`
	Amount      wxNativeAmt `json:"amount"`
}

type wxNativeAmt struct {
	Total    int    `json:"total"`    // cents (分)
	Currency string `json:"currency"` // CNY
}

type wxNativeResp struct {
	CodeURL string `json:"code_url"`
}

// Precreate calls /v3/pay/transactions/native and returns the QR code URI.
func (w *WeChat) Precreate(ctx context.Context, outTradeNo, desc string, totalCents int) (*PrecreateResult, error) {
	buf, err := json.Marshal(wxNativeReq{
		AppID:       w.AppID,
		MchID:       w.MchID,
		Description: desc,
		OutTradeNo:  outTradeNo,
		NotifyURL:   w.NotifyURL,
		Amount:      wxNativeAmt{Total: totalCents, Currency: "CNY"},
	})
	if err != nil {
		return nil, err
	}
	status, respBody, err := w.doSigned(ctx, http.MethodPost, "/v3/pay/transactions/native", buf, 64<<10)
	if err != nil {
		return nil, err
	}
	if status/100 != 2 {
		return nil, fmt.Errorf("wechat precreate: http %d: %s", status, string(respBody))
	}
	var nr wxNativeResp
	if err := json.Unmarshal(respBody, &nr); err != nil {
		return nil, fmt.Errorf("wechat precreate: parse: %w", err)
	}
	if nr.CodeURL == "" {
		return nil, fmt.Errorf("wechat precreate: empty code_url: %s", string(respBody))
	}
	return &PrecreateResult{QRCode: nr.CodeURL}, nil
}

// Query polls /v3/pay/transactions/out-trade-no/{out_trade_no} and reports whether the order is paid.
func (w *WeChat) Query(ctx context.Context, outTradeNo string) (*PaidNotice, bool, error) {
	path := "/v3/pay/transactions/out-trade-no/" + outTradeNo + "?mchid=" + w.MchID
	status, body, err := w.doSigned(ctx, http.MethodGet, path, nil, 64<<10)
	if err != nil {
		return nil, false, err
	}
	if status == http.StatusNotFound {
		return nil, false, nil
	}
	if status/100 != 2 {
		return nil, false, fmt.Errorf("wechat query: http %d: %s", status, string(body))
	}
	var q struct {
		OutTradeNo    string `json:"out_trade_no"`
		TransactionID string `json:"transaction_id"`
		TradeState    string `json:"trade_state"`
	}
	if err := json.Unmarshal(body, &q); err != nil {
		return nil, false, fmt.Errorf("wechat query: parse: %w", err)
	}
	if q.TradeState != "SUCCESS" {
		return nil, false, nil
	}
	return &PaidNotice{
		OrderNo:  q.OutTradeNo,
		TradeNo:  q.TransactionID,
		Provider: "wechat",
	}, true, nil
}

func (w *WeChat) doSigned(ctx context.Context, method, path string, reqBody []byte, maxBytes int64) (int, []byte, error) {
	var reader io.Reader
	if reqBody != nil {
		reader = bytes.NewReader(reqBody)
	}
	req, err := http.NewRequestWithContext(ctx, method, wxPayBase+path, reader)
	if err != nil {
		return 0, nil, err
	}
	auth, err := w.authHeader(method, path, reqBody)
	if err != nil {
		return 0, nil, err
	}
	req.Header.Set("Authorization", auth)
	req.Header.Set("Accept", "application/json")
	if reqBody != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	resp, err := w.HTTPClient.Do(req)
	if err != nil {
		return 0, nil, err
	}
	defer resp.Body.Close()
	body, err := readLimitedBody(resp.Body, maxBytes)
	if err != nil {
		return 0, nil, err
	}
	return resp.StatusCode, body, nil
}

// authHeader builds the WECHATPAY2-SHA256-RSA2048 Authorization header.
func (w *WeChat) authHeader(method, path string, body []byte) (string, error) {
	nonce := randomHex(16)
	ts := strconv.FormatInt(time.Now().Unix(), 10)
	h := sha256.New()
	var nl = [1]byte{'\n'}
	_, _ = io.WriteString(h, method)
	_, _ = h.Write(nl[:])
	_, _ = io.WriteString(h, path)
	_, _ = h.Write(nl[:])
	_, _ = io.WriteString(h, ts)
	_, _ = h.Write(nl[:])
	_, _ = io.WriteString(h, nonce)
	_, _ = h.Write(nl[:])
	if len(body) > 0 {
		_, _ = h.Write(body)
	}
	_, _ = h.Write(nl[:])
	var sum [sha256.Size]byte
	h.Sum(sum[:0])
	sig, err := rsa.SignPKCS1v15(rand.Reader, w.PrivKey, crypto.SHA256, sum[:])
	if err != nil {
		return "", err
	}
	enc := base64.StdEncoding.EncodeToString(sig)
	return fmt.Sprintf(`WECHATPAY2-SHA256-RSA2048 mchid="%s",nonce_str="%s",signature="%s",timestamp="%s",serial_no="%s"`,
		w.MchID, nonce, enc, ts, w.SerialNo), nil
}

// ---- Notification handling ----

type wxNotifyEnvelope struct {
	ID           string `json:"id"`
	EventType    string `json:"event_type"`
	ResourceType string `json:"resource_type"`
	Resource     struct {
		Algorithm      string `json:"algorithm"`
		Ciphertext     string `json:"ciphertext"`
		AssociatedData string `json:"associated_data"`
		Nonce          string `json:"nonce"`
	} `json:"resource"`
}

type wxNotifyResource struct {
	MchID         string `json:"mchid"`
	AppID         string `json:"appid"`
	OutTradeNo    string `json:"out_trade_no"`
	TransactionID string `json:"transaction_id"`
	TradeState    string `json:"trade_state"`
}

// VerifyNotifyHeaders verifies the Wechatpay-Signature header and 5-minute
// replay window against the platform certificate for Wechatpay-Serial,
// fetching /v3/certificates lazily when needed.
func (w *WeChat) VerifyNotifyHeaders(ctx context.Context, headers http.Header, body []byte) error {
	serial := headers.Get("Wechatpay-Serial")
	sigB64 := headers.Get("Wechatpay-Signature")
	ts := headers.Get("Wechatpay-Timestamp")
	nonce := headers.Get("Wechatpay-Nonce")
	if serial == "" || sigB64 == "" || ts == "" || nonce == "" {
		return fmt.Errorf("%w: missing Wechatpay-* headers", ErrBadSignature)
	}
	tsInt, err := strconv.ParseInt(ts, 10, 64)
	if err != nil {
		return fmt.Errorf("%w: bad timestamp", ErrBadSignature)
	}
	if d := time.Since(time.Unix(tsInt, 0)); d > 5*time.Minute || d < -5*time.Minute {
		return fmt.Errorf("%w: timestamp out of window (%s)", ErrBadSignature, d)
	}
	cert, err := w.platformCert(ctx, serial)
	if err != nil {
		return err
	}
	sig, err := base64.StdEncoding.DecodeString(sigB64)
	if err != nil {
		return fmt.Errorf("%w: signature base64", ErrBadSignature)
	}
	h := sha256.New()
	var nl = [1]byte{'\n'}
	_, _ = io.WriteString(h, ts)
	_, _ = h.Write(nl[:])
	_, _ = io.WriteString(h, nonce)
	_, _ = h.Write(nl[:])
	_, _ = h.Write(body)
	_, _ = h.Write(nl[:])
	var sum [sha256.Size]byte
	h.Sum(sum[:0])

	rsaPub, ok := cert.PublicKey.(*rsa.PublicKey)
	if !ok {
		return fmt.Errorf("%w: cert not RSA", ErrBadSignature)
	}
	if err := rsa.VerifyPKCS1v15(rsaPub, crypto.SHA256, sum[:], sig); err != nil {
		return fmt.Errorf("%w: %v", ErrBadSignature, err)
	}
	return nil
}

// platformCert returns the cached cert for serial, refreshing from /v3/certificates
// when missing or older than 6 hours.
func (w *WeChat) platformCert(ctx context.Context, serial string) (*x509.Certificate, error) {
	w.certMu.Lock()
	c, ok := w.platformCerts[serial]
	stale := time.Since(w.certsFetched) > 6*time.Hour
	w.certMu.Unlock()
	if ok && !stale {
		return c, nil
	}
	if err := w.refreshPlatformCerts(ctx); err != nil {
		if ok {
			return c, nil
		}
		return nil, err
	}
	w.certMu.Lock()
	c = w.platformCerts[serial]
	w.certMu.Unlock()
	if c == nil {
		return nil, fmt.Errorf("%w: unknown cert serial %s", ErrBadSignature, serial)
	}
	return c, nil
}

func (w *WeChat) refreshPlatformCerts(ctx context.Context) error {
	status, body, err := w.doSigned(ctx, http.MethodGet, "/v3/certificates", nil, 1<<20)
	if err != nil {
		return fmt.Errorf("fetch certs: %w", err)
	}
	if status/100 != 2 {
		return fmt.Errorf("fetch certs: http %d: %s", status, string(body))
	}
	var doc struct {
		Data []struct {
			SerialNo           string `json:"serial_no"`
			EncryptCertificate struct {
				Algorithm      string `json:"algorithm"`
				Nonce          string `json:"nonce"`
				AssociatedData string `json:"associated_data"`
				Ciphertext     string `json:"ciphertext"`
			} `json:"encrypt_certificate"`
		} `json:"data"`
	}
	if err := json.Unmarshal(body, &doc); err != nil {
		return fmt.Errorf("parse certs: %w", err)
	}
	aead, err := w.cipherAEAD()
	if err != nil {
		return err
	}
	out := make(map[string]*x509.Certificate, len(doc.Data))
	for _, d := range doc.Data {
		ec := d.EncryptCertificate
		plain, err := decryptGCMWith(aead, ec.Algorithm, ec.Nonce, ec.AssociatedData, ec.Ciphertext)
		if err != nil {
			continue
		}
		pblk, _ := pem.Decode(plain)
		if pblk == nil {
			continue
		}
		cert, err := x509.ParseCertificate(pblk.Bytes)
		if err != nil {
			continue
		}
		out[d.SerialNo] = cert
	}
	if len(out) == 0 {
		return fmt.Errorf("no certs decoded")
	}
	w.certMu.Lock()
	w.platformCerts = out
	w.certsFetched = time.Now()
	w.certMu.Unlock()
	return nil
}

// DecodeNotify decrypts and validates a WeChat v3 payment notification body.
func (w *WeChat) DecodeNotify(body []byte) (*PaidNotice, error) {
	var env wxNotifyEnvelope
	if err := json.Unmarshal(body, &env); err != nil {
		return nil, fmt.Errorf("%w: %v", ErrInvalidPayload, err)
	}
	aead, err := w.cipherAEAD()
	if err != nil {
		return nil, err
	}
	plain, err := decryptGCMWith(aead, env.Resource.Algorithm, env.Resource.Nonce, env.Resource.AssociatedData, env.Resource.Ciphertext)
	if err != nil {
		return nil, err
	}
	var res wxNotifyResource
	if err := json.Unmarshal(plain, &res); err != nil {
		return nil, fmt.Errorf("%w: inner json: %v", ErrInvalidPayload, err)
	}
	if res.MchID != w.MchID || res.AppID != w.AppID {
		return nil, fmt.Errorf("%w: mismatched merchant/app", ErrBadSignature)
	}
	if res.TradeState != "SUCCESS" {
		return nil, fmt.Errorf("trade_state=%s", res.TradeState)
	}
	return &PaidNotice{
		OrderNo:  res.OutTradeNo,
		TradeNo:  res.TransactionID,
		Provider: "wechat",
	}, nil
}

func (w *WeChat) cipherAEAD() (cipher.AEAD, error) {
	if w.aead != nil {
		return w.aead, nil
	}
	block, err := aes.NewCipher(w.APIv3Key)
	if err != nil {
		return nil, err
	}
	return cipher.NewGCM(block)
}

func decryptGCMWith(aead cipher.AEAD, algo, nonce, assoc, ciphertextB64 string) ([]byte, error) {
	if algo != "AEAD_AES_256_GCM" {
		return nil, fmt.Errorf("%w: unsupported algo %q", ErrInvalidPayload, algo)
	}
	ct, err := base64.StdEncoding.DecodeString(ciphertextB64)
	if err != nil {
		return nil, fmt.Errorf("%w: ciphertext base64: %v", ErrInvalidPayload, err)
	}
	plain, err := aead.Open(nil, []byte(nonce), ct, []byte(assoc))
	if err != nil {
		return nil, fmt.Errorf("%w: aes-gcm open: %v", ErrBadSignature, err)
	}
	return plain, nil
}

func randomHex(n int) string {
	b := make([]byte, n)
	_, _ = rand.Read(b)
	return hex.EncodeToString(b)
}
