package server

import (
	"context"
	"encoding/json"
	"net/http"
	"time"

	"router-billing/internal/db"
)

type statsStreamPayload struct {
	Total          int                `json:"total"`
	Active         int                `json:"active"`
	Expired        int                `json:"expired"`
	Users          int                `json:"users"`
	RevenueCents   int                `json:"revenue_cents"`
	Attention      db.AttentionCounts `json:"attention"`
	AttentionTotal int                `json:"attention_total"`
	TS             int64              `json:"ts"`
}

// handleAdminStatsStream streams live summary stats over SSE every 5 seconds.
func (a *App) handleAdminStatsStream(w http.ResponseWriter, r *http.Request) {
	serveSSE(w, r, "stats", 5*time.Second, func(ctx context.Context) ([]byte, error) {
		stats, _ := a.DB.Stats(ctx)
		att, _ := a.DB.Attention(ctx)
		return json.Marshal(statsStreamPayload{
			Total:          stats.Total,
			Active:         stats.Active,
			Expired:        stats.Expired,
			Users:          stats.Users,
			RevenueCents:   stats.RevenueCents,
			Attention:      att,
			AttentionTotal: att.Total(),
			TS:             time.Now().Unix(),
		})
	})
}
