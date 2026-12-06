package service

import (
	"context"
	"fmt"
	"log"
	"time"

	"router-billing/internal/db"
	"router-billing/internal/firewall"
	"router-billing/internal/models"
)

// MACService coordinates MAC state mutations across the database and firewall.
// FW uses firewall.API so nftables, iptables/ipset, and test fakes are interchangeable.
type MACService struct {
	DB *db.DB
	FW firewall.API
}

func New(d *db.DB, fw firewall.API) *MACService {
	return &MACService{DB: d, FW: fw}
}

// GrantFromOrder extends the order's MAC subscription and adds it to the firewall set.
func (s *MACService) GrantFromOrder(ctx context.Context, o *models.Order) error {
	m, err := s.DB.UpsertMAC(ctx, o.Mac, "paid-"+o.Plan, o.Days, o.UserID)
	if err != nil {
		return fmt.Errorf("upsert mac: %w", err)
	}
	if err := s.FW.Add(ctx, m.Mac); err != nil {
		log.Printf("warn: firewall add %s: %v", m.Mac, err)
		return err
	}
	log.Printf("granted %s for %d days (until %s) from order %s", m.Mac, o.Days, m.ExpiresAt.Format("2006-01-02"), o.OrderNo)
	return nil
}

// Extend upserts a MAC subscription by days and adds it to the firewall set.
func (s *MACService) Extend(ctx context.Context, mac, label string, days int, userID *int64) (*models.MAC, error) {
	m, err := s.DB.UpsertMAC(ctx, mac, label, days, userID)
	if err != nil {
		return nil, err
	}
	if err := s.FW.Add(ctx, m.Mac); err != nil {
		return nil, err
	}
	return m, nil
}

// Revoke marks mac as blocked in DB and removes it from the firewall set.
func (s *MACService) Revoke(ctx context.Context, mac string) error {
	if err := s.DB.SetMACStatus(ctx, mac, models.MACBlocked); err != nil {
		return err
	}
	return s.FW.Remove(ctx, mac)
}

// Delete removes mac from both DB and the firewall set.
func (s *MACService) Delete(ctx context.Context, mac string) error {
	if err := s.DB.DeleteMAC(ctx, mac); err != nil {
		return err
	}
	return s.FW.Remove(ctx, mac)
}

// Replace transfers a user's remaining time from oldMac to newMac in DB and updates the firewall set.
func (s *MACService) Replace(ctx context.Context, userID int64, oldMac, newMac, label string) (*models.MAC, error) {
	m, err := s.DB.ReplaceMAC(ctx, userID, oldMac, newMac, label)
	if err != nil {
		return nil, err
	}
	if err := s.FW.Remove(ctx, oldMac); err != nil {
		log.Printf("warn: firewall remove %s during replace: %v", oldMac, err)
	}
	if err := s.FW.Add(ctx, newMac); err != nil {
		return nil, fmt.Errorf("firewall add %s: %w", newMac, err)
	}
	return m, nil
}

// Resync rebuilds the firewall set from active MACs in DB.
func (s *MACService) Resync(ctx context.Context) error {
	macs, err := s.DB.ListActiveMACs(ctx)
	if err != nil {
		return err
	}
	now := time.Now()
	out := make([]string, 0, len(macs))
	for _, m := range macs {
		if m.ScheduleJSON != "" {
			if sched, err := models.ParseSchedule(m.ScheduleJSON); err == nil && !sched.Active(now) {
				continue
			}
		}
		out = append(out, m.Mac)
	}
	return s.FW.Sync(ctx, out)
}

// ApplySchedule immediately adds or removes mac in the firewall according to sched at now.
func (s *MACService) ApplySchedule(ctx context.Context, mac string, sched models.MacSchedule, now time.Time) {
	if sched.Active(now) {
		_ = s.FW.Add(ctx, mac)
	} else {
		_ = s.FW.Remove(ctx, mac)
	}
}

// EnforceSchedules applies time-of-day schedules to active MACs every minute
// without altering their DB status.
func (s *MACService) EnforceSchedules(ctx context.Context) {
	s.enforceSchedulesOnce(ctx)
	if ctx.Err() != nil {
		return
	}
	t := time.NewTicker(time.Minute)
	defer t.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-t.C:
			s.enforceSchedulesOnce(ctx)
		}
	}
}

func (s *MACService) enforceSchedulesOnce(ctx context.Context) {
	macs, err := s.DB.ListActiveMACs(ctx)
	if err != nil {
		return
	}
	hasScheduled := false
	for i := range macs {
		if macs[i].ScheduleJSON != "" {
			hasScheduled = true
			break
		}
	}
	if !hasScheduled {
		return
	}

	var present map[string]struct{}
	if cur, lerr := s.FW.List(ctx); lerr == nil {
		present = make(map[string]struct{}, len(cur))
		for _, addr := range cur {
			present[addr] = struct{}{}
		}
	}

	now := time.Now()
	for _, m := range macs {
		if m.ScheduleJSON == "" {
			continue
		}
		sched, err := models.ParseSchedule(m.ScheduleJSON)
		if err != nil {
			log.Printf("schedule: parse %s: %v", m.Mac, err)
			continue
		}
		if sched.Active(now) {
			if present != nil {
				if _, ok := present[m.Mac]; ok {
					continue
				}
			}
			if err := s.FW.Add(ctx, m.Mac); err != nil {
				log.Printf("schedule: add %s: %v", m.Mac, err)
			}
		} else {
			if present != nil {
				if _, ok := present[m.Mac]; !ok {
					continue
				}
			}
			if err := s.FW.Remove(ctx, m.Mac); err != nil {
				log.Printf("schedule: remove %s: %v", m.Mac, err)
			}
		}
	}
}

// ExpireDue marks expired DB rows and removes them from the firewall set.
func (s *MACService) ExpireDue(ctx context.Context) (int, error) {
	expired, err := s.DB.ExpireDueMACs(ctx)
	if err != nil {
		return 0, err
	}
	for _, m := range expired {
		if err := s.FW.Remove(ctx, m); err != nil {
			log.Printf("warn: firewall remove %s: %v", m, err)
		}
	}
	if len(expired) > 0 {
		log.Printf("expired %d MACs", len(expired))
	}
	return len(expired), nil
}
