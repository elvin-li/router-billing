package models

import (
	"strings"
	"time"
)

// --- MAC ---

type MACStatus string

const (
	MACActive  MACStatus = "active"
	MACExpired MACStatus = "expired"
	MACBlocked MACStatus = "blocked"
)

type MAC struct {
	ID           int64     `json:"id"`
	Mac          string    `json:"mac"`
	Label        string    `json:"label"`
	Status       MACStatus `json:"status"`
	ExpiresAt    time.Time `json:"expires_at"`
	UserID       *int64    `json:"user_id,omitempty"`
	ScheduleJSON string    `json:"schedule_json,omitempty"`
	Notes        string    `json:"notes,omitempty"` // free-text support notes
	CreatedAt    time.Time `json:"created_at"`
	UpdatedAt    time.Time `json:"updated_at"`
}

// --- Order ---

type OrderStatus string

const (
	OrderPending  OrderStatus = "pending"
	OrderPaid     OrderStatus = "paid"
	OrderFailed   OrderStatus = "failed"
	OrderRefunded OrderStatus = "refunded"
)

type Order struct {
	ID            int64       `json:"id"`
	OrderNo       string      `json:"order_no"`
	Mac           string      `json:"mac"`
	Plan          string      `json:"plan"`
	Days          int         `json:"days"`
	AmountCents   int         `json:"amount_cents"`
	Status        OrderStatus `json:"status"`
	PaymentMethod string      `json:"payment_method"`
	TradeNo       string      `json:"trade_no"`
	UserID        *int64      `json:"user_id,omitempty"`
	LastQueriedAt *time.Time  `json:"last_queried_at,omitempty"`
	PaidAt        *time.Time  `json:"paid_at,omitempty"`
	CreatedAt     time.Time   `json:"created_at"`
}

// --- User ---

type User struct {
	ID           int64  `json:"id"`
	Phone        string `json:"phone"`
	PasswordHash string `json:"-"`
	Suspended    bool   `json:"suspended"`
	// TOTPSecret holds the confirmed base32 TOTP secret ("" when 2FA is disabled).
	TOTPSecret string `json:"-"`
	// TOTPPending holds an unconfirmed secret awaiting the first valid TOTP code.
	TOTPPending string `json:"-"`
	// NotifyExpiry enables background SMS expiry reminders for this user.
	NotifyExpiry bool      `json:"notify_expiry"`
	CreatedAt    time.Time `json:"created_at"`
	UpdatedAt    time.Time `json:"updated_at"`
}

// --- TrustedDevice ---

// TrustedDevice represents a browser granted a 30-day 2FA challenge exemption
// after successful verification.
type TrustedDevice struct {
	ID        int64     `json:"id"`
	UserID    int64     `json:"user_id"`
	Token     string    `json:"-"`
	Label     string    `json:"label"`
	ExpiresAt time.Time `json:"expires_at"`
	LastSeen  time.Time `json:"last_seen"`
	CreatedAt time.Time `json:"created_at"`
}

// --- TOTP Backup Codes ---

// BackupCode is a single-use bcrypt-hashed recovery code; non-nil UsedAt marks it consumed.
type BackupCode struct {
	ID        int64      `json:"id"`
	UserID    int64      `json:"user_id"`
	CodeHash  string     `json:"-"`
	UsedAt    *time.Time `json:"used_at,omitempty"`
	CreatedAt time.Time  `json:"created_at"`
}

// --- PasswordReset ---

// PasswordReset holds an active SMS verification code for password recovery (at most one per user).
type PasswordReset struct {
	ID        int64     `json:"id"`
	UserID    int64     `json:"user_id"`
	CodeHash  string    `json:"-"` // bcrypt hash of 6-digit code
	Attempts  int       `json:"attempts"`
	ExpiresAt time.Time `json:"expires_at"`
	CreatedAt time.Time `json:"created_at"`
}

// --- Sighting ---

type Sighting struct {
	MAC       string    `json:"mac"`
	LastIP    string    `json:"last_ip"`
	Hostname  string    `json:"hostname"`
	FirstSeen time.Time `json:"first_seen"`
	LastSeen  time.Time `json:"last_seen"`
}

// --- Voucher ---

type Voucher struct {
	ID             int64      `json:"id"`
	Code           string     `json:"code"` // canonical dash-less code
	Days           int        `json:"days"`
	Label          string     `json:"label"`
	Batch          string     `json:"batch"`
	ExpiresAt      *time.Time `json:"expires_at,omitempty"`
	RedeemedAt     *time.Time `json:"redeemed_at,omitempty"`
	RedeemedByMac  string     `json:"redeemed_by_mac,omitempty"`
	RedeemedUserID *int64     `json:"redeemed_user_id,omitempty"`
	Revoked        bool       `json:"revoked"`
	CreatedAt      time.Time  `json:"created_at"`
}

// --- StatsDaily ---

type StatsDaily struct {
	Day          string    `json:"day"` // YYYY-MM-DD
	MacTotal     int       `json:"mac_total"`
	MacActive    int       `json:"mac_active"`
	UsersTotal   int       `json:"users_total"`
	RevenueCents int       `json:"revenue_cents"`
	PaidOrders   int       `json:"paid_orders"`
	SnapshotAt   time.Time `json:"snapshot_at"`
}

// --- Plan (DB-backed overlay over config) ---

type Plan struct {
	Key        string    `json:"key"`
	Label      string    `json:"label"`
	Days       int       `json:"days"`
	PriceCents int       `json:"price_cents"`
	SortOrder  int       `json:"sort_order"`
	Enabled    bool      `json:"enabled"`
	UpdatedAt  time.Time `json:"updated_at"`
}

// --- Validation ---

func hexUpper(b byte) (byte, bool) {
	switch {
	case b >= '0' && b <= '9':
		return b, true
	case b >= 'A' && b <= 'F':
		return b, true
	case b >= 'a' && b <= 'f':
		return b - ('a' - 'A'), true
	default:
		return 0, false
	}
}

// NormalizeMAC validates s (`^[0-9A-Fa-f]{2}([:-]?[0-9A-Fa-f]{2}){5}$`) and
// formats it as canonical uppercase AA:BB:CC:DD:EE:FF.
func NormalizeMAC(s string) (string, bool) {
	s = strings.TrimSpace(s)
	if len(s) < 12 || len(s) > 17 {
		return "", false
	}
	var out [17]byte
	pos := 0
	for pair := 0; pair < 6; pair++ {
		if pair > 0 {
			if pos < len(s) && (s[pos] == ':' || s[pos] == '-') {
				pos++
			}
			out[pair*3-1] = ':'
		}
		if pos+2 > len(s) {
			return "", false
		}
		hi, ok1 := hexUpper(s[pos])
		lo, ok2 := hexUpper(s[pos+1])
		if !ok1 || !ok2 {
			return "", false
		}
		out[pair*3] = hi
		out[pair*3+1] = lo
		pos += 2
	}
	if pos != len(s) {
		return "", false
	}
	if len(s) == 17 && s == string(out[:]) {
		return s, true
	}
	return string(out[:]), true
}

// ValidPhone matches Mainland China mobile numbers (11 digits starting with 1[3-9]).
func ValidPhone(s string) bool {
	s = strings.TrimSpace(s)
	if len(s) != 11 || s[0] != '1' || s[1] < '3' || s[1] > '9' {
		return false
	}
	for i := 2; i < 11; i++ {
		if s[i] < '0' || s[i] > '9' {
			return false
		}
	}
	return true
}

// ValidPassword checks password byte length (6..72, matching bcrypt's 72-byte limit).
func ValidPassword(p string) bool {
	return len(p) >= 6 && len(p) <= 72
}

// ValidPasswordStrong enforces strict password rules when security.password_strength="strict":
//   - Length 6..72 bytes.
//   - Passphrases of 10+ bytes pass directly.
//   - Passwords of 6..9 bytes require at least one ASCII letter and one digit,
//     and must not match commonWeakPasswords.
func ValidPasswordStrong(p string) bool {
	if !ValidPassword(p) {
		return false
	}
	if len(p) >= 10 {
		return true
	}
	if commonWeakPasswords[strings.ToLower(p)] {
		return false
	}
	hasLetter := false
	hasDigit := false
	for _, r := range p {
		switch {
		case r >= 'a' && r <= 'z', r >= 'A' && r <= 'Z':
			hasLetter = true
		case r >= '0' && r <= '9':
			hasDigit = true
		}
	}
	return hasLetter && hasDigit
}

// commonWeakPasswords lists common weak passwords rejected by ValidPasswordStrong.
var commonWeakPasswords = map[string]bool{
	"123456":    true,
	"password":  true,
	"123456789": true,
	"qwerty":    true,
	"abc123":    true,
	"111111":    true,
	"12345678":  true,
	"iloveyou":  true,
	"admin123":  true,
	"letmein":   true,
	"welcome":   true,
	"monkey":    true,
	"dragon":    true,
	"baseball":  true,
	"football":  true,
	"sunshine":  true,
	"princess":  true,
	"qwerty123": true,
}
