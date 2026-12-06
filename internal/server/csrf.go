package server

import (
	"context"
	"crypto/subtle"
	"net/http"
)

// Double-submit cookie CSRF protection:
//   - Every response ensures an `rb_csrf` cookie exists.
//   - Templates read `CSRFToken` from userCtx/adminCtx via csrfToken(r).
//   - Authenticated POST handlers require matching `_csrf` form field or `X-CSRF-Token` header.
const csrfCookieName = "rb_csrf"

type ctxKey int

const (
	csrfCtxKey ctxKey = iota + 1
	authedUserCtxKey
)

// csrfMiddleware ensures every request has an rb_csrf cookie.
// When the cookie is already present on the incoming request, no context allocation is needed.
func csrfMiddleware(h http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if c, err := r.Cookie(csrfCookieName); err == nil && len(c.Value) >= 32 {
			h.ServeHTTP(w, r)
			return
		}
		token := randomToken(32)
		setCookie(w, r, csrfCookieName, token, "/", 30*24*3600, false)
		ctx := context.WithValue(r.Context(), csrfCtxKey, token)
		h.ServeHTTP(w, r.WithContext(ctx))
	})
}

// csrfToken returns the active CSRF token from the incoming cookie or newly minted request context.
func csrfToken(r *http.Request) string {
	if c, err := r.Cookie(csrfCookieName); err == nil && len(c.Value) >= 32 {
		return c.Value
	}
	return csrfFromContext(r.Context())
}

func csrfFromContext(ctx context.Context) string {
	v, _ := ctx.Value(csrfCtxKey).(string)
	return v
}

// verifyCSRF reports whether a POST request carries a matching `_csrf` form field or `X-CSRF-Token` header.
func verifyCSRF(r *http.Request) bool {
	if r.Method != http.MethodPost {
		return true
	}
	c, err := r.Cookie(csrfCookieName)
	if err != nil || len(c.Value) < 32 {
		return false
	}
	tok := r.FormValue("_csrf")
	if tok == "" {
		tok = r.Header.Get("X-CSRF-Token")
	}
	return subtle.ConstantTimeCompare([]byte(tok), []byte(c.Value)) == 1
}
