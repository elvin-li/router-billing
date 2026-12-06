package server

import (
	"net/http"
	"strconv"

	"router-billing/internal/config"
)

var (
	hdrNosniff     = []string{"nosniff"}
	hdrSameOrigin  = []string{"SAMEORIGIN"}
	hdrReferrer    = []string{"same-origin"}
	hdrPermissions = []string{"interest-cohort=()"}
	hdrCSP         = []string{
		"default-src 'self'; " +
			"img-src 'self' data:; " +
			"style-src 'self' 'unsafe-inline'; " +
			"script-src 'self'; " +
			"connect-src 'self'; " +
			"frame-ancestors 'self'; " +
			"base-uri 'self'",
	}
)

// securityHeaders attaches standard security and CSP headers to every response,
// adding Strict-Transport-Security when the request arrived over HTTPS.
func (a *App) securityHeaders(h http.Handler) http.Handler {
	hsts := []string{buildHSTSHeader(a.Cfg.Security)}
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hdr := w.Header()
		hdr["X-Content-Type-Options"] = hdrNosniff
		hdr["X-Frame-Options"] = hdrSameOrigin
		hdr["Referrer-Policy"] = hdrReferrer
		hdr["Permissions-Policy"] = hdrPermissions
		hdr["Content-Security-Policy"] = hdrCSP
		if isHTTPS(r) {
			hdr["Strict-Transport-Security"] = hsts
		}
		h.ServeHTTP(w, r)
	})
}

// buildHSTSHeader composes the Strict-Transport-Security header value from config.
func buildHSTSHeader(s config.Security) string {
	maxAge := s.HSTSMaxAgeSeconds
	if maxAge <= 0 {
		maxAge = 31536000
	}
	out := "max-age=" + strconv.Itoa(maxAge)
	if s.HSTSIncludeSubdomains {
		out += "; includeSubDomains"
	}
	if s.HSTSPreload {
		out += "; preload"
	}
	return out
}
