package server

import (
	"context"
	"net/http"
	"time"

	"router-billing/internal/config"
	"router-billing/internal/models"
)

// handleAdminCharts serves GET /admin/charts.json with up to 30 daily snapshots plus live today totals.
func (a *App) handleAdminCharts(w http.ResponseWriter, r *http.Request) {
	rows, err := a.DB.ListStatsDaily(r.Context(), 30)
	if err != nil {
		http.Error(w, "db", http.StatusInternalServerError)
		return
	}
	live, _ := a.DB.Stats(r.Context())
	now := time.Now().UTC()
	today := now.Format("2006-01-02")
	if len(rows) == 0 || rows[len(rows)-1].Day != today {
		rows = append(rows, models.StatsDaily{
			Day:          today,
			MacTotal:     live.Total,
			MacActive:    live.Active,
			UsersTotal:   live.Users,
			RevenueCents: live.RevenueCents,
			SnapshotAt:   now,
		})
	} else {
		i := len(rows) - 1
		rows[i].MacTotal = live.Total
		rows[i].MacActive = live.Active
		rows[i].UsersTotal = live.Users
		rows[i].RevenueCents = live.RevenueCents
	}
	writeJSON(w, http.StatusOK, map[string]any{"rows": rows})
}

// effectivePlans returns the active plan set with DB overrides applied onto config defaults.
func (a *App) effectivePlans(ctx context.Context) map[string]config.Plan {
	out := make(map[string]config.Plan, len(a.Cfg.Plans))
	for k, p := range a.Cfg.Plans {
		out[k] = p
	}
	if dbPlans, err := a.DB.ListPlans(ctx); err == nil {
		for _, p := range dbPlans {
			if !p.Enabled {
				delete(out, p.Key)
				continue
			}
			out[p.Key] = config.Plan{Label: p.Label, Days: p.Days, PriceCents: p.PriceCents}
		}
	}
	return out
}
