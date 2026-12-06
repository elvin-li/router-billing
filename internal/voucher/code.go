// Package voucher generates and normalizes redemption codes.
//
// Format: 12 chars from an unambiguous alphabet (no 0/O/1/I/L), displayed
// grouped 4-4-4 with dashes (e.g. "7K8M-XQNR-3HJP"). DB stores the canonical
// dashless uppercase form.
package voucher

import (
	"crypto/rand"
	"errors"
	"strings"
)

// 31 chars — excludes 0/O/1/I/L to avoid visual ambiguity.
const alphabet = "23456789ABCDEFGHJKMNPQRSTUVWXYZ"

var (
	canonReplacer = strings.NewReplacer("-", "", " ", "")
	errBadLen     = errors.New("充值码必须是 12 位")
	errBadChar    = errors.New("充值码包含非法字符")
)

// New returns a fresh canonical (dashless, uppercase) 12-char code.
func New() (string, error) {
	var buf [12]byte
	if _, err := rand.Read(buf[:]); err != nil {
		return "", err
	}
	for i, b := range buf {
		buf[i] = alphabet[int(b)%len(alphabet)]
	}
	return string(buf[:]), nil
}

// Pretty inserts dashes every 4 chars for display.
func Pretty(code string) string {
	c := Canon(code)
	if len(c) <= 4 {
		return c
	}
	var b strings.Builder
	b.Grow(len(c) + (len(c)-1)/4)
	for i, r := range c {
		if i > 0 && i%4 == 0 {
			b.WriteByte('-')
		}
		b.WriteRune(r)
	}
	return b.String()
}

// Canon returns code stripped of dashes/spaces and converted to uppercase.
func Canon(code string) string {
	return strings.ToUpper(canonReplacer.Replace(strings.TrimSpace(code)))
}

// Validate checks canonical length and alphabet membership.
func Validate(code string) error {
	c := Canon(code)
	if len(c) != 12 {
		return errBadLen
	}
	for _, ch := range c {
		if !strings.ContainsRune(alphabet, ch) {
			return errBadChar
		}
	}
	return nil
}
