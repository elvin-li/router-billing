// Package sightings polls neighbor and DHCP tables to record recently seen devices.
package sightings

import (
	"context"
	"log"
	"time"

	"router-billing/internal/arp"
	"router-billing/internal/db"
	"router-billing/internal/dnsmasq"
)

// Tracker polls ARP/NDP neighbors in the background and upserts device_sightings rows.
type Tracker struct {
	DB         *db.DB
	Iface      string        // e.g. "br-paid"
	LeasesPath string        // e.g. "/tmp/dhcp.leases"
	Interval   time.Duration // poll cadence; default 30s
	Retain     time.Duration // sightings retention window; default 24h
}

func (t *Tracker) Run(ctx context.Context) {
	if t.Interval <= 0 {
		t.Interval = 30 * time.Second
	}
	if t.Retain <= 0 {
		t.Retain = 24 * time.Hour
	}
	// Populate sightings immediately on startup.
	t.scan(ctx)
	if ctx.Err() != nil {
		return
	}
	tick := time.NewTicker(t.Interval)
	defer tick.Stop()
	purge := time.NewTicker(time.Hour)
	defer purge.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-tick.C:
			t.scan(ctx)
		case <-purge.C:
			if err := t.DB.PurgeOldSightings(ctx, t.Retain); err != nil {
				log.Printf("sightings: purge: %v", err)
			}
		}
	}
}

func (t *Tracker) scan(ctx context.Context) {
	if t.Iface == "" {
		return
	}
	entries, err := arp.ListOnInterface(ctx, t.Iface)
	if err != nil {
		log.Printf("sightings: arp list: %v", err)
		return
	}
	if len(entries) == 0 || ctx.Err() != nil {
		return
	}
	var hosts map[string]string
	if t.LeasesPath != "" {
		hosts = dnsmasq.HostnameByMAC(t.LeasesPath)
	}
	items := make([]db.SightingInput, len(entries))
	for i, e := range entries {
		items[i] = db.SightingInput{
			MAC:      e.MAC,
			IP:       e.IP,
			Hostname: hosts[e.MAC],
		}
	}
	if err := t.DB.UpsertSightings(ctx, items); err != nil {
		log.Printf("sightings: batch upsert: %v", err)
	}
}
