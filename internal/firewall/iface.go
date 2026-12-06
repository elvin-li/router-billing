package firewall

import "context"

// API defines the MAC allowlist firewall operations implemented by nftables
// (Manager) and iptables/ipset (IPSetManager).
type API interface {
	EnsureSet(ctx context.Context) error
	Add(ctx context.Context, mac string) error
	Remove(ctx context.Context, mac string) error
	Sync(ctx context.Context, macs []string) error
	List(ctx context.Context) ([]string, error)
	Counters(ctx context.Context) (map[string]MACCounter, error)
}

var _ API = (*Manager)(nil)
