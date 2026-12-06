package firewall

import (
	"fmt"
	"strings"
)

// NewBackend constructs an API implementation for backend ("nftables" or "iptables").
// Empty backend defaults to nftables. family and tableName apply only to nftables.
func NewBackend(backend, family, tableName, set, iface string, dryRun bool) (API, error) {
	switch strings.ToLower(strings.TrimSpace(backend)) {
	case "", "nft", "nftables":
		m := New(family, tableName, set, iface)
		m.SetDryRun(dryRun)
		return m, nil
	case "ipt", "iptables", "ipset":
		m := NewIPSet(set, iface)
		m.SetDryRun(dryRun)
		return m, nil
	default:
		return nil, fmt.Errorf("unknown firewall.backend: %q (want nftables|iptables)", backend)
	}
}
