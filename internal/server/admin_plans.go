package server

import (
	"context"
	"log"
	"net/http"
	"sort"
	"strconv"
	"strings"

	"router-billing/internal/models"
)

// handleAdminPlans renders GET /admin/plans with merged DB and config plans.
func (a *App) handleAdminPlans(w http.ResponseWriter, r *http.Request) {
	a.render(w, "admin_plans.html", a.adminCtx(r, "plans", map[string]any{
		"Plans": a.activePlans(r.Context()),
	}))
}

// handleAdminPlanSave validates and upserts a plan override (POST /admin/plans/save).
func (a *App) handleAdminPlanSave(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		http.Redirect(w, r, "/admin/plans", http.StatusSeeOther)
		return
	}
	if err := r.ParseForm(); err != nil {
		http.Error(w, "form", http.StatusBadRequest)
		return
	}
	key := strings.TrimSpace(r.PostForm.Get("key"))
	label := strings.TrimSpace(r.PostForm.Get("label"))
	days, _ := strconv.Atoi(r.PostForm.Get("days"))
	price, _ := strconv.Atoi(r.PostForm.Get("price_cents"))
	sortOrder, _ := strconv.Atoi(r.PostForm.Get("sort_order"))
	enabled := r.PostForm.Get("enabled") != "off"

	if errCode, _, _ := validatePlanInput(key, label, days, price); errCode != "" {
		http.Redirect(w, r, "/admin/plans?err="+errCode, http.StatusSeeOther)
		return
	}
	p := models.Plan{
		Key: key, Label: label, Days: days, PriceCents: price,
		SortOrder: sortOrder, Enabled: enabled,
	}
	if err := a.DB.UpsertPlan(r.Context(), p); err != nil {
		log.Printf("plan save: %v", err)
		http.Redirect(w, r, "/admin/plans?err=internal", http.StatusSeeOther)
		return
	}
	a.DB.Audit(r.Context(), "admin", "plan_save", key, label)
	http.Redirect(w, r, "/admin/plans?ok=1", http.StatusSeeOther)
}

// handleAdminPlanDelete deletes a DB plan override (POST /admin/plans/delete).
func (a *App) handleAdminPlanDelete(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		http.Redirect(w, r, "/admin/plans", http.StatusSeeOther)
		return
	}
	if err := r.ParseForm(); err != nil {
		http.Error(w, "form", http.StatusBadRequest)
		return
	}
	key := strings.TrimSpace(r.PostForm.Get("key"))
	if err := a.DB.DeletePlan(r.Context(), key); err != nil {
		log.Printf("plan delete: %v", err)
	}
	a.DB.Audit(r.Context(), "admin", "plan_delete", key, "")
	http.Redirect(w, r, "/admin/plans?ok=1", http.StatusSeeOther)
}

// planKeyOK checks that s matches [A-Za-z0-9_-]{1,32}.
func planKeyOK(s string) bool {
	if len(s) == 0 || len(s) > 32 {
		return false
	}
	for i := 0; i < len(s); i++ {
		c := s[i]
		switch {
		case c >= 'a' && c <= 'z', c >= 'A' && c <= 'Z', c >= '0' && c <= '9', c == '-', c == '_':
		default:
			return false
		}
	}
	return true
}

// activePlans merges config-defined plans with DB overrides (including disabled rows) sorted by SortOrder then Days.
func (a *App) activePlans(ctx context.Context) []models.Plan {
	out := make(map[string]models.Plan, len(a.Cfg.Plans))
	for k, p := range a.Cfg.Plans {
		out[k] = models.Plan{
			Key: k, Label: p.Label, Days: p.Days,
			PriceCents: p.PriceCents, Enabled: true,
		}
	}
	if dbPlans, err := a.DB.ListPlans(ctx); err == nil {
		for _, p := range dbPlans {
			out[p.Key] = p
		}
	}
	res := make([]models.Plan, 0, len(out))
	for _, p := range out {
		res = append(res, p)
	}
	sort.Slice(res, func(i, j int) bool {
		if res[i].SortOrder != res[j].SortOrder {
			return res[i].SortOrder < res[j].SortOrder
		}
		if res[i].Days != res[j].Days {
			return res[i].Days < res[j].Days
		}
		return res[i].Key < res[j].Key
	})
	return res
}
