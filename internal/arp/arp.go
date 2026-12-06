package arp

import (
	"bytes"
	"context"
	"fmt"
	"net/netip"
	"os/exec"
	"strings"
	"time"
)

// Entry represents one neighbor table entry.
type Entry struct {
	IP    string
	MAC   string
	State string // REACHABLE / STALE / DELAY / etc.
}

// Lookup returns the uppercase MAC for ip, or "" if not found.
func Lookup(ctx context.Context, ip string) (string, error) {
	out, err := runNeigh(ctx, 2*time.Second, "to", ip)
	if err != nil {
		return "", fmt.Errorf("ip neigh: %w", err)
	}
	for rest := out; rest != ""; {
		var line string
		line, rest, _ = strings.Cut(rest, "\n")
		prevLladdr := false
		for line != "" {
			var tok string
			tok, line = nextField(line)
			if tok == "" {
				break
			}
			if prevLladdr {
				return strings.ToUpper(tok), nil
			}
			prevLladdr = tok == "lladdr"
		}
	}
	return "", nil
}

// ListOnInterface returns reachable neighbor entries on iface (e.g. "br-paid"),
// skipping entries without an lladdr (FAILED / INCOMPLETE).
func ListOnInterface(ctx context.Context, iface string) ([]Entry, error) {
	out, err := runNeigh(ctx, 3*time.Second, "dev", iface)
	if err != nil {
		return nil, fmt.Errorf("ip neigh show dev %s: %w", iface, err)
	}
	return parseNeighOutput(out), nil
}

func runNeigh(ctx context.Context, timeout time.Duration, argKey, argVal string) (string, error) {
	ctx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	var out bytes.Buffer
	cmd := exec.CommandContext(ctx, "ip", "neigh", "show", argKey, argVal)
	cmd.Stdout = &out
	if err := cmd.Run(); err != nil {
		return "", err
	}
	return out.String(), nil
}

// parseNeighOutput parses `ip neigh` output in source order, deduplicated by first-seen MAC.
func parseNeighOutput(out string) []Entry {
	if out == "" {
		return nil
	}
	var entries []Entry
	var seen map[string]struct{}
	for rest := out; rest != ""; {
		var line string
		line, rest, _ = strings.Cut(rest, "\n")
		ipStr, rem := nextField(line)
		if ipStr == "" || rem == "" {
			continue
		}
		if addr, err := netip.ParseAddr(ipStr); err != nil || addr.Zone() != "" {
			continue
		}
		var mac, state string
		prevLladdr := false
		for rem != "" {
			var tok string
			tok, rem = nextField(rem)
			if tok == "" {
				break
			}
			if prevLladdr {
				mac = strings.ToUpper(tok)
				prevLladdr = false
			}
			switch tok {
			case "lladdr":
				prevLladdr = true
			case "REACHABLE", "STALE", "DELAY", "PROBE", "PERMANENT", "NOARP", "FAILED", "INCOMPLETE":
				state = tok
			}
		}
		if mac == "" || state == "FAILED" || state == "INCOMPLETE" {
			continue
		}
		if seen == nil {
			seen = make(map[string]struct{}, 8)
		} else if _, dup := seen[mac]; dup {
			continue
		}
		seen[mac] = struct{}{}
		entries = append(entries, Entry{IP: ipStr, MAC: mac, State: state})
	}
	return entries
}

func nextField(s string) (field, rest string) {
	i := 0
	for i < len(s) && (s[i] == ' ' || s[i] == '\t' || s[i] == '\r') {
		i++
	}
	s = s[i:]
	j := 0
	for j < len(s) && s[j] != ' ' && s[j] != '\t' && s[j] != '\r' {
		j++
	}
	return s[:j], s[j:]
}
