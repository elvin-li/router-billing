// Package totp implements RFC 6238 Time-based One-Time Passwords (6 digits,
// 30s period, HMAC-SHA1) compatible with standard authenticator apps.
package totp

import (
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha1" //nolint:gosec // RFC 6238 default; required for standard authenticator compatibility.
	"crypto/subtle"
	"encoding/base32"
	"encoding/binary"
	"fmt"
	"net/url"
	"strconv"
	"strings"
	"time"
)

const (
	period = 30 // seconds per code, RFC 6238 default
	digits = 6
)

var b32NoPad = base32.StdEncoding.WithPadding(base32.NoPadding)

// GenerateSecret returns a fresh unpadded base32-encoded 160-bit secret (RFC 4226 §4).
func GenerateSecret() (string, error) {
	var buf [20]byte
	if _, err := rand.Read(buf[:]); err != nil {
		return "", err
	}
	return b32NoPad.EncodeToString(buf[:]), nil
}

// Code computes the 6-digit TOTP code for secretB32 at unixTime.
func Code(secretB32 string, unixTime int64) (string, error) {
	key, err := decodeSecret(secretB32)
	if err != nil {
		return "", err
	}
	return hotp(key, unixTime/period), nil
}

// Verify reports whether code matches secretB32 at now within ±1 step of clock skew.
func Verify(secretB32, code string, now time.Time) bool {
	if len(code) != digits {
		return false
	}
	key, err := decodeSecret(secretB32)
	if err != nil {
		return false
	}
	t := now.Unix() / period
	for skew := int64(-1); skew <= 1; skew++ {
		want := hotp(key, t+skew)
		if subtle.ConstantTimeCompare([]byte(want), []byte(code)) == 1 {
			return true
		}
	}
	return false
}

// ProvisioningURI builds an otpauth:// URI for QR enrollment.
func ProvisioningURI(secretB32, accountName, issuer string) string {
	if issuer == "" {
		issuer = "router-billing"
	}
	label := url.PathEscape(issuer + ":" + accountName)
	v := url.Values{
		"secret":    {cleanSecret(secretB32)},
		"issuer":    {issuer},
		"period":    {strconv.Itoa(period)},
		"digits":    {strconv.Itoa(digits)},
		"algorithm": {"SHA1"},
	}
	return "otpauth://totp/" + label + "?" + v.Encode()
}

func cleanSecret(s string) string {
	var b strings.Builder
	b.Grow(len(s))
	for i := 0; i < len(s); i++ {
		c := s[i]
		switch c {
		case ' ', '\t', '\n', '\r', '-', '=':
			continue
		}
		if c >= 'a' && c <= 'z' {
			c -= 'a' - 'A'
		}
		b.WriteByte(c)
	}
	return b.String()
}

func decodeSecret(s string) ([]byte, error) {
	// Strip whitespace, dashes, and optional padding, then normalize to uppercase.
	return b32NoPad.DecodeString(cleanSecret(s))
}

func hotp(key []byte, counter int64) string {
	var buf [8]byte
	binary.BigEndian.PutUint64(buf[:], uint64(counter))
	h := hmac.New(sha1.New, key) //nolint:gosec // RFC 6238 default.
	_, _ = h.Write(buf[:])
	var sum [sha1.Size]byte
	h.Sum(sum[:0])
	off := sum[len(sum)-1] & 0x0f
	code := (uint32(sum[off]&0x7f) << 24) |
		(uint32(sum[off+1]) << 16) |
		(uint32(sum[off+2]) << 8) |
		uint32(sum[off+3])
	return fmt.Sprintf("%06d", code%1_000_000)
}
