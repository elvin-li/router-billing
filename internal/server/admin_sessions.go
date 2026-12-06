package server

import (
	"log"
	"net/http"
	"strconv"
	"strings"
)

// handleAdminSessions renders GET /admin/sessions with all active admin and user sessions.
func (a *App) handleAdminSessions(w http.ResponseWriter, r *http.Request) {
	list, err := a.DB.ListActiveSessions(r.Context(), 500)
	if err != nil {
		http.Error(w, "db", http.StatusInternalServerError)
		return
	}
	myTok := cookieValue(r, adminCookieName)
	for i := range list {
		if list[i].Token == myTok {
			list[i].IsCurrent = true
		}
	}
	a.render(w, "admin_sessions.html", a.adminCtx(r, "sessions", map[string]any{
		"Sessions": list,
		"MyToken":  myTok,
		"AdminTTL": int(a.Cfg.Security.AdminSessionTTL().Hours()),
		"UserTTL":  int(a.Cfg.Security.UserSessionTTL().Hours() / 24),
	}))
}

// handleAdminSessionRevoke revokes a single session by token (POST /admin/sessions/revoke).
func (a *App) handleAdminSessionRevoke(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		http.Redirect(w, r, "/admin/sessions", http.StatusSeeOther)
		return
	}
	if err := r.ParseForm(); err != nil {
		http.Error(w, "form", http.StatusBadRequest)
		return
	}
	tok := strings.TrimSpace(r.PostForm.Get("token"))
	if tok == "" {
		http.Redirect(w, r, "/admin/sessions?err=invalid", http.StatusSeeOther)
		return
	}
	if err := a.DB.DeleteSession(r.Context(), tok); err != nil {
		log.Printf("revoke session: %v", err)
		http.Redirect(w, r, "/admin/sessions?err=internal", http.StatusSeeOther)
		return
	}
	a.DB.Audit(r.Context(), "admin", "session_revoke", maskTok(tok), "ip="+clientIP(r))
	http.Redirect(w, r, "/admin/sessions?ok=1", http.StatusSeeOther)
}

// handleAdminSessionPanic revokes every user session and every admin session except the caller's.
func (a *App) handleAdminSessionPanic(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		http.Redirect(w, r, "/admin/sessions", http.StatusSeeOther)
		return
	}
	keep := cookieValue(r, adminCookieName)
	if keep == "" {
		http.Redirect(w, r, "/admin/sessions?err=internal", http.StatusSeeOther)
		return
	}
	adminKilled, err := a.DB.DeleteAllAdminSessionsExcept(r.Context(), keep)
	if err != nil {
		log.Printf("panic admin: %v", err)
		http.Redirect(w, r, "/admin/sessions?err=internal", http.StatusSeeOther)
		return
	}
	userKilled, err := a.DB.DeleteAllUserSessions(r.Context())
	if err != nil {
		log.Printf("panic users: %v", err)
		http.Redirect(w, r, "/admin/sessions?err=internal", http.StatusSeeOther)
		return
	}
	a.DB.Audit(r.Context(), "admin", "panic_logout", "",
		"admin_killed="+strconv.FormatInt(adminKilled, 10)+" user_killed="+strconv.FormatInt(userKilled, 10)+" ip="+clientIP(r))
	http.Redirect(w, r, "/admin/sessions?ok=panic", http.StatusSeeOther)
}

// handleAdminSessionRevokeAllAdmin revokes every admin session except the caller's.
func (a *App) handleAdminSessionRevokeAllAdmin(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		http.Redirect(w, r, "/admin/sessions", http.StatusSeeOther)
		return
	}
	keep := cookieValue(r, adminCookieName)
	if keep == "" {
		http.Redirect(w, r, "/admin/sessions?err=internal", http.StatusSeeOther)
		return
	}
	n, err := a.DB.DeleteAllAdminSessionsExcept(r.Context(), keep)
	if err != nil {
		log.Printf("revoke-all-admin: %v", err)
		http.Redirect(w, r, "/admin/sessions?err=internal", http.StatusSeeOther)
		return
	}
	a.DB.Audit(r.Context(), "admin", "session_revoke_all_admin", "",
		strconv.FormatInt(n, 10)+" sessions killed; ip="+clientIP(r))
	http.Redirect(w, r, "/admin/sessions?ok=1", http.StatusSeeOther)
}

func maskTok(t string) string {
	if len(t) < 12 {
		return "***"
	}
	return t[:4] + "..." + t[len(t)-4:]
}
