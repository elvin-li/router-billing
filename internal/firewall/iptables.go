package firewall

import (
	"context"
	"fmt"
	"log"
	"os/exec"
	"strconv"
	"strings"
	"sync"
)

// IPSetManager implements API using ipset (hash:mac with counters) for iptables systems.
// External firewall rules match the set (`iptables -m set --match-set <set> src`);
// IPSetManager mutates only set membership.
type IPSetManager struct {
	Set      string // e.g. "mac_paid"
	IPSetBin string // /usr/sbin/ipset
	dryRun   bool
	mu       sync.Mutex
}

// NewIPSet returns an IPSetManager for the named ipset.
func NewIPSet(set, _ string) *IPSetManager {
	bin, err := exec.LookPath("ipset")
	if err != nil {
		bin = "/usr/sbin/ipset"
	}
	return &IPSetManager{Set: set, IPSetBin: bin}
}

// SetDryRun enables logging ipset commands without executing them.
func (m *IPSetManager) SetDryRun(v bool) { m.dryRun = v }

// EnsureSet idempotently creates the hash:mac ipset with per-element counters.
func (m *IPSetManager) EnsureSet(ctx context.Context) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	if err := m.run(ctx, "create", m.Set, "hash:mac", "counters", "-exist"); err != nil {
		return fmt.Errorf("ipset create: %w", err)
	}
	return nil
}

// Add inserts one MAC idempotently.
func (m *IPSetManager) Add(ctx context.Context, mac string) error {
	if !validMAC(mac) {
		return fmt.Errorf("invalid mac: %q", mac)
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.run(ctx, "add", m.Set, mac, "-exist")
}

// Remove deletes one MAC idempotently.
func (m *IPSetManager) Remove(ctx context.Context, mac string) error {
	if !validMAC(mac) {
		return fmt.Errorf("invalid mac: %q", mac)
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.run(ctx, "del", m.Set, mac, "-exist")
}

// Sync atomically replaces all elements via `ipset restore -exist`.
func (m *IPSetManager) Sync(ctx context.Context, macs []string) error {
	m.mu.Lock()
	defer m.mu.Unlock()

	var b strings.Builder
	b.Grow(8 + len(m.Set) + len(macs)*(6+len(m.Set)+17))
	b.WriteString("flush ")
	b.WriteString(m.Set)
	b.WriteByte('\n')
	for _, mac := range macs {
		if !validMAC(mac) {
			log.Printf("firewall(ipset): skip invalid mac %q during sync", mac)
			continue
		}
		b.WriteString("add ")
		b.WriteString(m.Set)
		b.WriteByte(' ')
		b.WriteString(mac)
		b.WriteByte('\n')
	}
	script := b.String()
	if m.dryRun {
		log.Printf("firewall(ipset dry-run): restore <<EOF\n%sEOF", script)
		return nil
	}
	if _, stderr, err := execCmd(ctx, m.IPSetBin, strings.NewReader(script), false, "restore", "-exist"); err != nil {
		return fmt.Errorf("ipset restore: %w (%s)", err, stderr)
	}
	return nil
}

// List returns all uppercase MACs currently present in the set.
func (m *IPSetManager) List(ctx context.Context) ([]string, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	out, err := m.runOut(ctx, "list", m.Set)
	if err != nil {
		return nil, err
	}
	return parseIPSetList(out), nil
}

// Counters returns per-MAC packet and byte counters (zero when counters are disabled).
func (m *IPSetManager) Counters(ctx context.Context) (map[string]MACCounter, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	out, err := m.runOut(ctx, "list", m.Set)
	if err != nil {
		return nil, err
	}
	return parseIPSetCounters(out), nil
}

func (m *IPSetManager) run(ctx context.Context, args ...string) error {
	if m.dryRun {
		log.Printf("firewall(ipset dry-run): %s %s", m.IPSetBin, strings.Join(args, " "))
		return nil
	}
	if _, stderr, err := execCmd(ctx, m.IPSetBin, nil, false, args...); err != nil {
		for _, benign := range []string{"already added", "not in set", "already exists"} {
			if containsFold(stderr, benign) || containsFold(err.Error(), benign) {
				return nil
			}
		}
		return fmt.Errorf("ipset %s: %w (%s)", strings.Join(args, " "), err, stderr)
	}
	return nil
}

func (m *IPSetManager) runOut(ctx context.Context, args ...string) (string, error) {
	if m.dryRun {
		return "", nil
	}
	out, stderr, err := execCmd(ctx, m.IPSetBin, nil, true, args...)
	if err != nil {
		return "", fmt.Errorf("ipset %s: %w (%s)", strings.Join(args, " "), err, stderr)
	}
	return string(out), nil
}

func parseIPSetList(out string) []string {
	var members []string
	body := ipsetMembersSection(out)
	for body != "" {
		var line string
		line, body, _ = strings.Cut(body, "\n")
		mac, _ := nextToken(line)
		if validMAC(mac) {
			members = append(members, strings.ToUpper(mac))
		}
	}
	return members
}

func parseIPSetCounters(out string) map[string]MACCounter {
	res := map[string]MACCounter{}
	body := ipsetMembersSection(out)
	for body != "" {
		var line string
		line, body, _ = strings.Cut(body, "\n")
		mac, rem := nextToken(line)
		if !validMAC(mac) {
			continue
		}
		var c MACCounter
		for rem != "" {
			var key string
			key, rem = nextToken(rem)
			if key == "packets" || key == "bytes" {
				var val string
				val, rem = nextToken(rem)
				if val != "" {
					n, _ := parseUint(val)
					if key == "packets" {
						c.Packets = n
					} else {
						c.Bytes = n
					}
				}
			}
		}
		res[strings.ToUpper(mac)] = c
	}
	return res
}

func ipsetMembersSection(out string) string {
	for rest := out; rest != ""; {
		var line string
		line, rest, _ = strings.Cut(rest, "\n")
		if strings.HasPrefix(line, "Members:") {
			return rest
		}
	}
	return ""
}

func nextToken(s string) (tok, rest string) {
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

func parseUint(s string) (uint64, error) {
	return strconv.ParseUint(s, 10, 64)
}

var _ API = (*IPSetManager)(nil)
