package server

import (
	"context"
	"log"
	"net/http"
	"strconv"
	"time"

	"router-billing/internal/models"
)

// handleAdminMACSchedule serves GET/POST /admin/macs/schedule for per-MAC time-of-day access windows.
func (a *App) handleAdminMACSchedule(w http.ResponseWriter, r *http.Request) {
	if r.Method == http.MethodPost {
		a.handleAdminMACScheduleSave(w, r)
		return
	}
	mac, ok := models.NormalizeMAC(r.URL.Query().Get("mac"))
	if !ok {
		http.Redirect(w, r, "/admin/macs?err=invalid_mac", http.StatusSeeOther)
		return
	}
	m, err := a.DB.GetMAC(r.Context(), mac)
	if err != nil || m == nil {
		http.Redirect(w, r, "/admin/macs?err=invalid_mac", http.StatusSeeOther)
		return
	}
	sched, _ := models.ParseSchedule(m.ScheduleJSON)
	a.render(w, "admin_mac_schedule.html", a.adminCtx(r, "macs", map[string]any{
		"MAC":         m,
		"Schedule":    sched,
		"HasSchedule": !sched.IsEmpty(),
	}))
}

func (a *App) handleAdminMACScheduleSave(w http.ResponseWriter, r *http.Request) {
	if err := r.ParseForm(); err != nil {
		http.Error(w, "form", http.StatusBadRequest)
		return
	}
	mac, ok := models.NormalizeMAC(r.PostForm.Get("mac"))
	if !ok {
		http.Redirect(w, r, "/admin/macs?err=invalid_mac", http.StatusSeeOther)
		return
	}
	if r.PostForm.Get("clear") == "1" {
		if err := a.DB.SetMACSchedule(r.Context(), mac, ""); err != nil {
			log.Printf("clear schedule %s: %v", mac, err)
		}
		a.MACSvc.ApplySchedule(r.Context(), mac, models.MacSchedule{}, time.Now())
		a.DB.Audit(r.Context(), "admin", "schedule_clear", mac, "")
		http.Redirect(w, r, "/admin/macs?ok=1", http.StatusSeeOther)
		return
	}
	days := make([]int, 0, len(r.PostForm["days"]))
	for _, v := range r.PostForm["days"] {
		if d, err := strconv.Atoi(v); err == nil && d >= 1 && d <= 7 {
			days = append(days, d)
		}
	}
	sh, _ := strconv.Atoi(r.PostForm.Get("start_hr"))
	sm, _ := strconv.Atoi(r.PostForm.Get("start_min"))
	eh, _ := strconv.Atoi(r.PostForm.Get("end_hr"))
	em, _ := strconv.Atoi(r.PostForm.Get("end_min"))
	startMin := sh*60 + sm
	endMin := eh*60 + em
	if startMin < 0 || startMin > 1439 || endMin < 0 || endMin > 1439 || len(days) == 0 {
		http.Redirect(w, r, "/admin/macs/schedule?mac="+mac+"&err=invalid_days", http.StatusSeeOther)
		return
	}
	sched := models.MacSchedule{Days: days, StartMin: startMin, EndMin: endMin}
	if err := a.DB.SetMACSchedule(r.Context(), mac, sched.JSON()); err != nil {
		log.Printf("save schedule %s: %v", mac, err)
		http.Redirect(w, r, "/admin/macs/schedule?mac="+mac+"&err=internal", http.StatusSeeOther)
		return
	}
	a.DB.Audit(r.Context(), "admin", "schedule_set", mac, sched.String())
	go a.MACSvc.ApplySchedule(context.Background(), mac, sched, time.Now())
	http.Redirect(w, r, "/admin/macs?ok=1", http.StatusSeeOther)
}
