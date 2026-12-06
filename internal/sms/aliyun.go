package sms

import (
	"context"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha1" //nolint:gosec // Aliyun Dysmsapi requires HMAC-SHA1.
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"sort"
	"strings"
	"time"
)

// Aliyun implements Provider for Alibaba Cloud Dysmsapi (SendSms).
type Aliyun struct {
	AccessKeyID     string
	AccessKeySecret string
	SignName        string
	TemplateCode    string

	HTTPClient *http.Client
	Endpoint   string

	nowFn   func() time.Time
	nonceFn func() string
}

const aliyunEndpoint = "https://dysmsapi.aliyuncs.com"

var (
	defaultAliyunHTTPClient = &http.Client{Timeout: 10 * time.Second}
	aliyunEscaper           = strings.NewReplacer("+", "%20", "*", "%2A", "%7E", "~")
)

type aliyunCodeParam struct {
	Code string `json:"code"`
}

// NewAliyun constructs an Aliyun SMS provider with a 10s HTTP timeout.
func NewAliyun(accessKeyID, accessKeySecret, signName, templateCode string) *Aliyun {
	return &Aliyun{
		AccessKeyID:     accessKeyID,
		AccessKeySecret: accessKeySecret,
		SignName:        signName,
		TemplateCode:    templateCode,
		HTTPClient:      &http.Client{Timeout: 10 * time.Second},
		Endpoint:        aliyunEndpoint,
		nowFn:           func() time.Time { return time.Now().UTC() },
		nonceFn:         defaultNonce,
	}
}

func (a *Aliyun) Name() string { return "aliyun" }

// Send posts a signed SendSms request. Plain-text messages are wrapped as `{"code":"..."}`.
func (a *Aliyun) Send(ctx context.Context, phone, message string) error {
	if a == nil {
		return ErrNotConfigured
	}
	client := a.HTTPClient
	if client == nil {
		client = defaultAliyunHTTPClient
	}
	endpoint := a.Endpoint
	if endpoint == "" {
		endpoint = aliyunEndpoint
	}

	tmplParams := message
	if !looksLikeJSON(message) {
		b, _ := json.Marshal(aliyunCodeParam{Code: message})
		tmplParams = string(b)
	}

	var now time.Time
	if a.nowFn != nil {
		now = a.nowFn()
	}
	if now.IsZero() {
		now = time.Now().UTC()
	}
	var nonce string
	if a.nonceFn != nil {
		nonce = a.nonceFn()
	}
	if nonce == "" {
		nonce = defaultNonce()
	}

	form := url.Values{
		"AccessKeyId":      {a.AccessKeyID},
		"SignatureMethod":  {"HMAC-SHA1"},
		"SignatureVersion": {"1.0"},
		"SignatureNonce":   {nonce},
		"Timestamp":        {now.UTC().Format("2006-01-02T15:04:05Z")},
		"Format":           {"JSON"},
		"Version":          {"2017-05-25"},
		"Action":           {"SendSms"},
		"PhoneNumbers":     {phone},
		"SignName":         {a.SignName},
		"TemplateCode":     {a.TemplateCode},
		"TemplateParam":    {tmplParams},
	}
	form.Set("Signature", signAliyunValues("POST", "/", form, a.AccessKeySecret))

	req, err := http.NewRequestWithContext(ctx, http.MethodPost, endpoint, strings.NewReader(form.Encode()))
	if err != nil {
		return err
	}
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded;charset=utf-8")
	resp, err := client.Do(req)
	if err != nil {
		return fmt.Errorf("aliyun sms: %w", err)
	}
	body, readErr := io.ReadAll(io.LimitReader(resp.Body, 64<<10))
	_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 4<<10))
	_ = resp.Body.Close()
	if readErr != nil {
		return fmt.Errorf("aliyun sms: read body: %w", readErr)
	}
	if resp.StatusCode/100 != 2 {
		return fmt.Errorf("aliyun sms: http %d: %s", resp.StatusCode, string(body))
	}
	var r struct {
		Code      string `json:"Code"`
		Message   string `json:"Message"`
		RequestID string `json:"RequestId"`
	}
	if err := json.Unmarshal(body, &r); err != nil {
		return fmt.Errorf("aliyun sms: parse response: %w; body=%s", err, string(body))
	}
	if r.Code != "OK" {
		return fmt.Errorf("aliyun sms: %s/%s (request_id=%s)", r.Code, r.Message, r.RequestID)
	}
	return nil
}

// signAliyun produces the Aliyun RPC HMAC-SHA1 signature.
func signAliyun(method, canonicalURI string, params map[string]string, secret string) string {
	v := make(url.Values, len(params))
	for k, val := range params {
		v.Set(k, val)
	}
	return signAliyunValues(method, canonicalURI, v, secret)
}

func signAliyunValues(method, canonicalURI string, params url.Values, secret string) string {
	keys := make([]string, 0, len(params))
	for k := range params {
		if k == "Signature" {
			continue
		}
		keys = append(keys, k)
	}
	sort.Strings(keys)
	var sb strings.Builder
	for i, k := range keys {
		if i > 0 {
			sb.WriteByte('&')
		}
		sb.WriteString(aliyunEscape(k))
		sb.WriteByte('=')
		sb.WriteString(aliyunEscape(params.Get(k)))
	}
	mac := hmac.New(sha1.New, []byte(secret+"&")) //nolint:gosec // Aliyun Dysmsapi requires HMAC-SHA1.
	_, _ = io.WriteString(mac, method)
	_, _ = io.WriteString(mac, "&")
	_, _ = io.WriteString(mac, aliyunEscape(canonicalURI))
	_, _ = io.WriteString(mac, "&")
	_, _ = io.WriteString(mac, aliyunEscape(sb.String()))
	return base64.StdEncoding.EncodeToString(mac.Sum(nil))
}

// aliyunEscape applies RFC 3986 percent-encoding (`%20` for space, `%2A` for `*`, raw `~`).
func aliyunEscape(s string) string {
	return aliyunEscaper.Replace(url.QueryEscape(s))
}

func defaultNonce() string {
	b := make([]byte, 16)
	_, _ = rand.Read(b)
	return hex.EncodeToString(b)
}

func looksLikeJSON(s string) bool {
	t := strings.TrimSpace(s)
	return strings.HasPrefix(t, "{") && strings.HasSuffix(t, "}")
}
