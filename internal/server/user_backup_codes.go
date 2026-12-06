package server

import (
	"context"
	"crypto/rand"
	"log"
	"net/http"
	"strings"

	"golang.org/x/crypto/bcrypt"

	"router-billing/internal/models"
)

// Single-use 8-character TOTP recovery codes, generated on initial 2FA confirmation
// and on manual regeneration from /user/2fa.
const (
	backupCodeCount  = 10
	backupCodeLen    = 8
	backupCodeAlpha  = "ABCDEFGHJKLMNPQRSTUVWXYZ23456789" // omits 0/O/1/I/L
	backupCodeMinLen = 8
	backupCodeMaxLen = 20
)

// generateBackupCodes returns n uniformly distributed recovery codes from backupCodeAlpha.
func generateBackupCodes(n int) ([]string, error) {
	if n <= 0 {
		n = backupCodeCount
	}
	raw := make([]byte, n*backupCodeLen)
	if _, err := rand.Read(raw); err != nil {
		return nil, err
	}
	for i, b := range raw {
		raw[i] = backupCodeAlpha[int(b)%len(backupCodeAlpha)]
	}
	out := make([]string, n)
	for i := 0; i < n; i++ {
		out[i] = string(raw[i*backupCodeLen : (i+1)*backupCodeLen])
	}
	return out, nil
}

func hashBackupCodes(codes []string) ([]string, error) {
	out := make([]string, len(codes))
	for i, c := range codes {
		h, err := bcryptHash(c)
		if err != nil {
			return nil, err
		}
		out[i] = h
	}
	return out, nil
}

func looksLikeBackupCode(s string) bool {
	s = normalizeBackupCode(s)
	if len(s) < backupCodeMinLen || len(s) > backupCodeMaxLen {
		return false
	}
	for i := 0; i < len(s); i++ {
		c := s[i]
		if !(c >= 'A' && c <= 'Z') && !(c >= '0' && c <= '9') {
			return false
		}
	}
	return true
}

// normalizeBackupCode strips spaces, dashes, and tabs and converts ASCII letters to uppercase.
func normalizeBackupCode(s string) string {
	var b strings.Builder
	b.Grow(len(s))
	for _, r := range s {
		switch r {
		case ' ', '-', '\t':
			continue
		}
		if r >= 'a' && r <= 'z' {
			r -= 'a' - 'A'
		}
		b.WriteRune(r)
	}
	return b.String()
}

// verifyAndConsumeBackupCode checks code against every unused backup code for userID
// in constant slot count and marks the matching row used.
func (a *App) verifyAndConsumeBackupCode(ctx context.Context, userID int64, code string) (bool, error) {
	candidate := []byte(normalizeBackupCode(code))
	rows, err := a.DB.UnusedBackupCodes(ctx, userID)
	if err != nil {
		return false, err
	}
	matched := int64(0)
	for _, r := range rows {
		if bcrypt.CompareHashAndPassword([]byte(r.CodeHash), candidate) == nil {
			matched = r.ID
		}
	}
	if matched == 0 {
		return false, nil
	}
	if err := a.DB.MarkBackupCodeUsed(ctx, matched); err != nil {
		return false, err
	}
	return true, nil
}

func (a *App) renderBackupCodesOnce(w http.ResponseWriter, r *http.Request, user *models.User, codes []string) {
	a.render(w, "user_2fa_codes.html", a.userCtx(r, "2fa", map[string]any{
		"User":  user,
		"Codes": codes,
	}))
}

func (a *App) generateAndStoreBackupCodes(ctx context.Context, userID int64) ([]string, error) {
	plain, err := generateBackupCodes(backupCodeCount)
	if err != nil {
		return nil, err
	}
	hashes, err := hashBackupCodes(plain)
	if err != nil {
		return nil, err
	}
	if err := a.DB.ReplaceBackupCodes(ctx, userID, hashes); err != nil {
		return nil, err
	}
	return plain, nil
}

// handleUser2FARegenerateCodes replaces the user's existing backup codes with 10 fresh ones.
func (a *App) handleUser2FARegenerateCodes(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		http.Redirect(w, r, "/user/2fa", http.StatusSeeOther)
		return
	}
	user := a.currentUser(r)
	if user == nil {
		http.Redirect(w, r, "/user/login", http.StatusSeeOther)
		return
	}
	if user.TOTPSecret == "" {
		http.Redirect(w, r, "/user/2fa?err=2fa_not_enrolled", http.StatusSeeOther)
		return
	}
	codes, err := a.generateAndStoreBackupCodes(r.Context(), user.ID)
	if err != nil {
		log.Printf("regenerate backup codes %d: %v", user.ID, err)
		http.Redirect(w, r, "/user/2fa?err=internal", http.StatusSeeOther)
		return
	}
	a.DB.Audit(r.Context(), "user:"+user.Phone, "2fa_backup_codes_regenerated", "", "ip="+clientIP(r))
	a.renderBackupCodesOnce(w, r, user, codes)
}
