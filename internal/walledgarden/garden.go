// Package walledgarden resolves configured domains on an interval and syncs
// their IPv4 addresses into an nftables allowlist set (with 25h element timeouts)
// so unpaid devices can reach payment and captive-portal endpoints.
package walledgarden

import (
	"context"
	"log"
	"net"
	"net/netip"
	"strings"
	"sync"
	"time"

	"router-billing/internal/firewall"
)

type Resolver struct {
	FW              *firewall.Manager
	SetName         string        // e.g. "wg_paid"
	Domains         []string      // configured hostnames
	RefreshInterval time.Duration // default 5 minutes
	// Lookup overrides DNS resolution in tests; nil uses net.DefaultResolver.
	Lookup func(ctx context.Context, host string) ([]string, error)

	mu      sync.Mutex
	lastIPs map[string]bool // most recently resolved IPv4 set
}

func (r *Resolver) Run(ctx context.Context) {
	if r.FW == nil || len(r.Domains) == 0 || r.SetName == "" {
		return
	}
	if r.RefreshInterval <= 0 {
		r.RefreshInterval = 5 * time.Minute
	}
	if err := r.FW.EnsureWalledGardenSet(ctx, r.SetName); err != nil {
		log.Printf("walledgarden: ensure set: %v", err)
	}
	r.refresh(ctx)
	if ctx.Err() != nil {
		return
	}
	t := time.NewTicker(r.RefreshInterval)
	defer t.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-t.C:
			r.refresh(ctx)
		}
	}
}

func (r *Resolver) refresh(ctx context.Context) {
	hosts := make([]string, 0, len(r.Domains))
	seenHosts := make(map[string]struct{}, len(r.Domains))
	for _, raw := range r.Domains {
		host := strings.TrimPrefix(strings.TrimSpace(strings.ToLower(raw)), "*.")
		if host == "" {
			continue
		}
		if _, dup := seenHosts[host]; dup {
			continue
		}
		seenHosts[host] = struct{}{}
		hosts = append(hosts, host)
	}
	if len(hosts) == 0 {
		return
	}

	r.mu.Lock()
	hint := len(r.lastIPs)
	r.mu.Unlock()

	resolved := make(map[string]bool, hint)
	var resMu sync.Mutex
	var wg sync.WaitGroup
	sem := make(chan struct{}, 4)

	for _, host := range hosts {
		if ctx.Err() != nil {
			break
		}
		sem <- struct{}{}
		wg.Add(1)
		go func(h string) {
			defer wg.Done()
			defer func() { <-sem }()
			if ctx.Err() != nil {
				return
			}
			ips, err := r.lookup(ctx, h)
			if err != nil {
				log.Printf("walledgarden: lookup %s: %v", h, err)
				return
			}
			resMu.Lock()
			for _, ip := range ips {
				if addr, err := netip.ParseAddr(ip); err == nil && addr.Is4() {
					resolved[ip] = true
				}
			}
			resMu.Unlock()
		}(host)
	}
	wg.Wait()

	if len(resolved) == 0 {
		return
	}

	r.mu.Lock()
	prev := r.lastIPs
	r.lastIPs = resolved
	r.mu.Unlock()

	var add, remove []string
	for ip := range resolved {
		if !prev[ip] {
			add = append(add, ip)
		}
	}
	for ip := range prev {
		if !resolved[ip] {
			remove = append(remove, ip)
		}
	}

	if len(add) > 0 {
		if err := r.FW.AddWalledGardenIPs(ctx, r.SetName, add); err != nil {
			log.Printf("walledgarden: add: %v", err)
		}
	}
	if len(remove) > 0 {
		if err := r.FW.RemoveWalledGardenIPs(ctx, r.SetName, remove); err != nil {
			log.Printf("walledgarden: remove: %v", err)
		}
	}
	log.Printf("walledgarden: %d domains → %d IPs (+%d -%d)", len(r.Domains), len(resolved), len(add), len(remove))
}

func (r *Resolver) lookup(ctx context.Context, host string) ([]string, error) {
	if r.Lookup != nil {
		return r.Lookup(ctx, host)
	}
	ctx, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	return net.DefaultResolver.LookupHost(ctx, host)
}
