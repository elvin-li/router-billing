// Package sms defines the SMS Provider interface, nil-safe Sender wrapper,
// and Console/Aliyun providers.
package sms

import (
	"context"
	"errors"
	"log"
	"sync"
	"time"
)

// Provider is implemented by concrete SMS backends.
type Provider interface {
	Send(ctx context.Context, phone, message string) error
	// Name returns a stable provider identifier for logging and audit (e.g. "console", "aliyun").
	Name() string
}

// ErrNotConfigured is returned by Sender when no provider is configured.
var ErrNotConfigured = errors.New("sms: provider not configured")

// Sender wraps an optional Provider with nil-safe helpers.
type Sender struct {
	P Provider
}

// Send returns ErrNotConfigured when P is nil; otherwise delegates to P.Send.
func (s *Sender) Send(ctx context.Context, phone, message string) error {
	if s == nil || s.P == nil {
		return ErrNotConfigured
	}
	return s.P.Send(ctx, phone, message)
}

// Available reports whether a provider is configured.
func (s *Sender) Available() bool {
	return s != nil && s.P != nil
}

// Name returns the provider name or "none".
func (s *Sender) Name() string {
	if s == nil || s.P == nil {
		return "none"
	}
	return s.P.Name()
}

// --- Console provider --------------------------------------------------------

// Console logs SMS messages to standard log output and retains the latest cap
// entries in memory for /admin/sms-log and test assertions.
type Console struct {
	mu  sync.Mutex
	log []Record
	cap int
}

// Record represents one in-memory console SMS entry.
type Record struct {
	At      time.Time
	Phone   string
	Message string
}

// NewConsole constructs a Console provider with ring-buffer capacity cap (default 50).
func NewConsole(cap int) *Console {
	if cap <= 0 {
		cap = 50
	}
	return &Console{cap: cap, log: make([]Record, 0, cap)}
}

func (c *Console) Name() string { return "console" }

func (c *Console) Send(_ context.Context, phone, message string) error {
	rec := Record{At: time.Now().UTC(), Phone: phone, Message: message}
	c.mu.Lock()
	if len(c.log) < c.cap {
		c.log = append(c.log, rec)
	} else {
		copy(c.log, c.log[1:])
		c.log[c.cap-1] = rec
	}
	c.mu.Unlock()
	log.Printf("sms(console) → %s: %s", phone, message)
	return nil
}

// Recent returns a copy of the retained entries (oldest first, newest last).
func (c *Console) Recent() []Record {
	c.mu.Lock()
	defer c.mu.Unlock()
	out := make([]Record, len(c.log))
	copy(out, c.log)
	return out
}
