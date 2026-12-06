package server

import "net/http"

// handleAdminAPITokens renders GET /admin/api-tokens as a read-only summary of
// configured Bearer tokens (label, scope, rate limit, and masked 4-character prefix).
// Tokens are managed exclusively in config.yaml and generated via --gen-api-token.
func (a *App) handleAdminAPITokens(w http.ResponseWriter, r *http.Request) {
	type row struct {
		Label    string
		Prefix   string
		ReadOnly bool
		PerMin   int
		Empty    bool
	}
	rows := make([]row, 0, len(a.Cfg.APITokens))
	for _, t := range a.Cfg.APITokens {
		label := t.Label
		if label == "" {
			label = "(unlabeled)"
		}
		prefix := "(empty!)"
		if t.Token != "" {
			prefix = voucherCodePrefix(t.Token)
		}
		rows = append(rows, row{
			Label:    label,
			Prefix:   prefix,
			ReadOnly: t.ReadOnly,
			PerMin:   t.RateLimitPerMin,
			Empty:    t.Token == "",
		})
	}
	a.render(w, "admin_api_tokens.html", a.adminCtx(r, "api-tokens", map[string]any{
		"Tokens": rows,
	}))
}
