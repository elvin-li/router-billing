// Package notify delivers signed JSON events to a configured webhook URL
// over a serialized 64-entry queue with configurable retry backoff.
package notify

import (
	"bytes"
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"log"
	"net/http"
	"time"
)

// DefaultBackoffSchedule defines retry wait intervals after successive delivery failures.
var DefaultBackoffSchedule = []time.Duration{
	2 * time.Second,
	30 * time.Second,
	5 * time.Minute,
}

type Event struct {
	Type    string    `json:"type"`
	At      time.Time `json:"at"`
	Actor   string    `json:"actor,omitempty"`
	MAC     string    `json:"mac,omitempty"`
	UserID  int64     `json:"user_id,omitempty"`
	Amount  int       `json:"amount_cents,omitempty"`
	Days    int       `json:"days,omitempty"`
	Detail  string    `json:"detail,omitempty"`
	OrderNo string    `json:"order_no,omitempty"`
	Voucher string    `json:"voucher,omitempty"`
}

type Notifier struct {
	URL    string
	Secret string

	// RetryDelay configures a single-retry delay when BackoffSchedule is nil.
	RetryDelay time.Duration

	// BackoffSchedule configures retry intervals (nil uses DefaultBackoffSchedule;
	// empty slice disables retries).
	BackoffSchedule []time.Duration

	HTTPClient *http.Client
	queue      chan Event

	// OnDelivery is invoked synchronously on the worker goroutine after each
	// delivery attempt (statusCode is 0 on transport failure).
	OnDelivery func(ev Event, attempt int, statusCode int, durationMs int64, err error)
}

func New(url, secret string) *Notifier {
	if url == "" {
		return &Notifier{}
	}
	// Keep BackoffSchedule nil so post-New overrides to RetryDelay or BackoffSchedule take effect.
	return &Notifier{
		URL:        url,
		Secret:     secret,
		HTTPClient: &http.Client{Timeout: 8 * time.Second},
		queue:      make(chan Event, 64),
	}
}

// schedule returns BackoffSchedule if non-nil, [RetryDelay] if RetryDelay > 0,
// or DefaultBackoffSchedule.
func (n *Notifier) schedule() []time.Duration {
	if n.BackoffSchedule != nil {
		return n.BackoffSchedule
	}
	if n.RetryDelay > 0 {
		return []time.Duration{n.RetryDelay}
	}
	return DefaultBackoffSchedule
}

// Run processes queued events until ctx is canceled.
func (n *Notifier) Run(ctx context.Context) {
	if n.URL == "" {
		return
	}
	for {
		select {
		case <-ctx.Done():
			return
		case ev := <-n.queue:
			n.deliver(ctx, ev)
		}
	}
}

// Send enqueues ev without blocking, dropping with a log line when the queue is full.
func (n *Notifier) Send(ev Event) {
	if n == nil || n.URL == "" {
		return
	}
	if ev.At.IsZero() {
		ev.At = time.Now().UTC()
	}
	select {
	case n.queue <- ev:
	default:
		log.Printf("notify: queue full, dropping %s/%s", ev.Type, ev.MAC)
	}
}

func (n *Notifier) deliver(ctx context.Context, ev Event) {
	body, err := json.Marshal(ev)
	if err != nil {
		log.Printf("notify: marshal event: %v", err)
		return
	}
	var sigHeader string
	if n.Secret != "" {
		mac := hmac.New(sha256.New, []byte(n.Secret))
		_, _ = mac.Write(body)
		var sum [sha256.Size]byte
		mac.Sum(sum[:0])
		sigHeader = "sha256=" + hex.EncodeToString(sum[:])
	}

	for attempt := 0; ; attempt++ {
		req, err := http.NewRequestWithContext(ctx, http.MethodPost, n.URL, bytes.NewReader(body))
		if err != nil {
			log.Printf("notify: build request: %v", err)
			if n.OnDelivery != nil {
				n.OnDelivery(ev, attempt, 0, 0, err)
			}
			return
		}
		req.Header.Set("Content-Type", "application/json")
		req.Header.Set("User-Agent", "router-billing/1 notify")
		if sigHeader != "" {
			req.Header.Set("X-Router-Billing-Signature", sigHeader)
		}

		start := time.Now()
		resp, err := n.HTTPClient.Do(req)
		statusCode := 0
		if err == nil {
			statusCode = resp.StatusCode
			_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 4<<10))
			_ = resp.Body.Close()
			if statusCode/100 == 2 {
				if n.OnDelivery != nil {
					n.OnDelivery(ev, attempt, statusCode, time.Since(start).Milliseconds(), nil)
				}
				return
			}
			err = fmt.Errorf("http %d", statusCode)
		}
		if n.OnDelivery != nil {
			n.OnDelivery(ev, attempt, statusCode, time.Since(start).Milliseconds(), err)
		}
		sched := n.schedule()
		if attempt >= len(sched) {
			log.Printf("notify: drop %s/%s after %d attempts: %v", ev.Type, ev.MAC, attempt+1, err)
			return
		}
		delay := sched[attempt]
		log.Printf("notify: %s/%s attempt %d failed (%v); retrying in %s",
			ev.Type, ev.MAC, attempt+1, err, delay)
		timer := time.NewTimer(delay)
		select {
		case <-ctx.Done():
			timer.Stop()
			return
		case <-timer.C:
		}
	}
}
