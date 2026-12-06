package server

import (
	"context"
	"net/http"
	"time"
)

type publicHealthOKResp struct {
	Status        string `json:"status"`
	Version       string `json:"version"`
	UptimeSeconds int    `json:"uptime_seconds"`
}

type publicHealthErrResp struct {
	Status string `json:"status"`
	Error  string `json:"error"`
}

// handlePublicHealth serves GET /health and /healthz for unauthenticated readiness probes.
// Returns 200 when a 2-second SQLite ping succeeds, or 503 otherwise.
func (a *App) handlePublicHealth(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		http.Error(w, "GET only", http.StatusMethodNotAllowed)
		return
	}

	ctx, cancel := context.WithTimeout(r.Context(), 2*time.Second)
	defer cancel()

	if _, err := a.DB.Exec(ctx, `SELECT 1`); err != nil {
		writeJSON(w, http.StatusServiceUnavailable, publicHealthErrResp{
			Status: "degraded",
			Error:  "db ping: " + err.Error(),
		})
		return
	}

	writeJSON(w, http.StatusOK, publicHealthOKResp{
		Status:        "ok",
		Version:       a.Version,
		UptimeSeconds: int(time.Since(a.StartAt).Seconds()),
	})
}
