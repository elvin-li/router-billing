package firewall

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"log"
	"os/exec"
	"strings"
	"sync"
	"time"
)

// Manager synchronizes the nftables MAC allowlist and walled-garden IPv4 sets.
// Base chains and rules are provisioned externally by firewall-billing.sh.
type Manager struct {
	Family string // inet
	Table  string // billing
	Set    string // mac_paid
	NftBin string // /usr/sbin/nft
	mu     sync.Mutex
	dryRun bool
}

func New(family, table, setName, _ string) *Manager {
	bin, err := exec.LookPath("nft")
	if err != nil {
		bin = "/usr/sbin/nft"
	}
	return &Manager{
		Family: family,
		Table:  table,
		Set:    setName,
		NftBin: bin,
	}
}

// SetDryRun enables logging nft commands without executing them.
func (m *Manager) SetDryRun(v bool) { m.dryRun = v }

// EnsureSet idempotently creates the table and MAC set with per-element counters,
// falling back to a plain set when counter sets are unsupported or incompatible.
func (m *Manager) EnsureSet(ctx context.Context) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	if err := m.run(ctx, "add", "table", m.Family, m.Table); err != nil {
		return fmt.Errorf("ensure table: %w", err)
	}
	if err := m.run(ctx, "add", "set", m.Family, m.Table, m.Set,
		"{ type ether_addr; counter; }"); err != nil {
		if isExistsError(err) {
			return nil
		}
		if err2 := m.run(ctx, "add", "set", m.Family, m.Table, m.Set,
			"{ type ether_addr; }"); err2 != nil && !isExistsError(err2) {
			return fmt.Errorf("ensure set: %w", err2)
		}
	}
	return nil
}

// Add inserts one MAC idempotently.
func (m *Manager) Add(ctx context.Context, mac string) error {
	if !validMAC(mac) {
		return fmt.Errorf("invalid mac: %q", mac)
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	if err := m.run(ctx, "add", "element", m.Family, m.Table, m.Set, "{ "+mac+" }"); err != nil && !isExistsError(err) {
		return err
	}
	return nil
}

// Remove deletes one MAC idempotently.
func (m *Manager) Remove(ctx context.Context, mac string) error {
	if !validMAC(mac) {
		return fmt.Errorf("invalid mac: %q", mac)
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	if err := m.run(ctx, "delete", "element", m.Family, m.Table, m.Set, "{ "+mac+" }"); err != nil && !isNotFoundError(err) && !isExistsError(err) {
		return err
	}
	return nil
}

// EnsureWalledGardenSet idempotently creates an IPv4 allowlist set with element timeouts.
func (m *Manager) EnsureWalledGardenSet(ctx context.Context, setName string) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	if err := m.run(ctx, "add", "table", m.Family, m.Table); err != nil {
		return fmt.Errorf("ensure wg table: %w", err)
	}
	if err := m.run(ctx, "add", "set", m.Family, m.Table, setName,
		"{ type ipv4_addr; flags timeout; }"); err != nil && !isExistsError(err) {
		return fmt.Errorf("ensure wg set: %w", err)
	}
	return nil
}

// AddWalledGardenIPs inserts IPs with a 25h timeout idempotently.
func (m *Manager) AddWalledGardenIPs(ctx context.Context, setName string, ips []string) error {
	if len(ips) == 0 {
		return nil
	}
	var b strings.Builder
	b.Grow(4 + len(ips)*28)
	b.WriteString("{ ")
	for i, ip := range ips {
		if i > 0 {
			b.WriteString(", ")
		}
		b.WriteString(ip)
		b.WriteString(" timeout 25h")
	}
	b.WriteString(" }")

	m.mu.Lock()
	defer m.mu.Unlock()
	if err := m.run(ctx, "add", "element", m.Family, m.Table, setName, b.String()); err != nil && !isExistsError(err) {
		return err
	}
	return nil
}

// RemoveWalledGardenIPs deletes IPs idempotently.
func (m *Manager) RemoveWalledGardenIPs(ctx context.Context, setName string, ips []string) error {
	if len(ips) == 0 {
		return nil
	}
	var b strings.Builder
	b.Grow(4 + len(ips)*17)
	b.WriteString("{ ")
	for i, ip := range ips {
		if i > 0 {
			b.WriteString(", ")
		}
		b.WriteString(ip)
	}
	b.WriteString(" }")

	m.mu.Lock()
	defer m.mu.Unlock()
	if err := m.run(ctx, "delete", "element", m.Family, m.Table, setName, b.String()); err != nil && !isNotFoundError(err) && !isExistsError(err) {
		return err
	}
	return nil
}

// Sync atomically replaces the set contents in a single `nft -f -` transaction.
func (m *Manager) Sync(ctx context.Context, macs []string) error {
	m.mu.Lock()
	defer m.mu.Unlock()

	var b strings.Builder
	b.Grow(64 + len(macs)*19)
	b.WriteString("flush set ")
	b.WriteString(m.Family)
	b.WriteByte(' ')
	b.WriteString(m.Table)
	b.WriteByte(' ')
	b.WriteString(m.Set)
	b.WriteByte('\n')

	count := 0
	for _, mac := range macs {
		if !validMAC(mac) {
			log.Printf("firewall: skip invalid mac %q during sync", mac)
			continue
		}
		if count == 0 {
			b.WriteString("add element ")
			b.WriteString(m.Family)
			b.WriteByte(' ')
			b.WriteString(m.Table)
			b.WriteByte(' ')
			b.WriteString(m.Set)
			b.WriteString(" { ")
		} else {
			b.WriteString(", ")
		}
		b.WriteString(mac)
		count++
	}
	if count > 0 {
		b.WriteString(" }\n")
	}

	script := b.String()
	if m.dryRun {
		log.Printf("firewall(dry-run): nft -f - <<EOF\n%sEOF", script)
		return nil
	}
	if _, stderr, err := execCmd(ctx, m.NftBin, strings.NewReader(script), false, "-f", "-"); err != nil {
		return fmt.Errorf("sync set: nft -f -: %w (%s)", err, stderr)
	}
	if count > 0 {
		log.Printf("firewall: synced %d MACs into %s/%s/%s", count, m.Family, m.Table, m.Set)
	}
	return nil
}

// MACCounter holds per-MAC packet and byte counters.
type MACCounter struct {
	Packets uint64
	Bytes   uint64
}

// Counters returns per-MAC traffic counters, or an empty non-nil map when counters are absent.
func (m *Manager) Counters(ctx context.Context) (map[string]MACCounter, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.dryRun {
		return map[string]MACCounter{}, nil
	}
	out, stderr, err := execCmd(ctx, m.NftBin, nil, true, "-j", "list", "set", m.Family, m.Table, m.Set)
	if err != nil {
		return nil, fmt.Errorf("nft -j list set %s %s %s: %w (%s)", m.Family, m.Table, m.Set, err, stderr)
	}
	return parseCountersBytes(out)
}

// parseCounters handles both with- and without-counter nftables JSON shapes.
func parseCounters(j string) (map[string]MACCounter, error) {
	if j == "" {
		return map[string]MACCounter{}, nil
	}
	return parseCountersBytes([]byte(j))
}

func parseCountersBytes(b []byte) (map[string]MACCounter, error) {
	if len(b) == 0 {
		return map[string]MACCounter{}, nil
	}
	var doc struct {
		NFT []struct {
			Set *struct {
				Elem []json.RawMessage `json:"elem"`
			} `json:"set,omitempty"`
		} `json:"nftables"`
	}
	if err := json.Unmarshal(b, &doc); err != nil {
		return nil, fmt.Errorf("nft json: %w", err)
	}
	total := 0
	for _, item := range doc.NFT {
		if item.Set != nil {
			total += len(item.Set.Elem)
		}
	}
	out := make(map[string]MACCounter, total)
	for _, item := range doc.NFT {
		if item.Set == nil {
			continue
		}
		for _, raw := range item.Set.Elem {
			lead := firstNonSpace(raw)
			if lead == '"' {
				var s string
				if err := json.Unmarshal(raw, &s); err == nil {
					if mac := strings.ToUpper(s); validMAC(mac) {
						out[mac] = MACCounter{}
					}
				}
				continue
			}
			if lead == '{' {
				var wrap struct {
					Elem struct {
						Val     string `json:"val"`
						Counter struct {
							Packets uint64 `json:"packets"`
							Bytes   uint64 `json:"bytes"`
						} `json:"counter"`
					} `json:"elem"`
				}
				if err := json.Unmarshal(raw, &wrap); err == nil {
					if mac := strings.ToUpper(wrap.Elem.Val); validMAC(mac) {
						out[mac] = MACCounter{
							Packets: wrap.Elem.Counter.Packets,
							Bytes:   wrap.Elem.Counter.Bytes,
						}
					}
				}
			}
		}
	}
	return out, nil
}

func firstNonSpace(b []byte) byte {
	for _, c := range b {
		if c != ' ' && c != '\t' && c != '\n' && c != '\r' {
			return c
		}
	}
	return 0
}

// List returns all uppercase MACs currently present in the set.
func (m *Manager) List(ctx context.Context) ([]string, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.dryRun {
		return nil, nil
	}
	raw, stderr, err := execCmd(ctx, m.NftBin, nil, true, "list", "set", m.Family, m.Table, m.Set)
	if err != nil {
		return nil, fmt.Errorf("nft list set %s %s %s: %w (%s)", m.Family, m.Table, m.Set, err, stderr)
	}
	out := string(raw)
	open := strings.IndexByte(out, '{')
	close := strings.LastIndexByte(out, '}')
	if open < 0 || close <= open {
		return nil, nil
	}
	var macs []string
	for body := out[open+1 : close]; body != ""; {
		var tok string
		tok, body, _ = strings.Cut(body, ",")
		tok = strings.TrimSpace(tok)
		if tok == "" {
			continue
		}
		if idx := strings.IndexByte(tok, ' '); idx > 0 {
			tok = tok[:idx]
		}
		if validMAC(tok) {
			macs = append(macs, strings.ToUpper(tok))
		}
	}
	return macs, nil
}

func (m *Manager) run(ctx context.Context, args ...string) error {
	if m.dryRun {
		log.Printf("firewall(dry-run): nft %s", strings.Join(args, " "))
		return nil
	}
	if _, stderr, err := execCmd(ctx, m.NftBin, nil, false, args...); err != nil {
		return fmt.Errorf("nft %s: %w (%s)", strings.Join(args, " "), err, stderr)
	}
	return nil
}

func execCmd(ctx context.Context, bin string, stdin io.Reader, wantOut bool, args ...string) ([]byte, string, error) {
	ctx, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, bin, args...) //nolint:gosec
	cmd.Stdin = stdin
	var stdout, stderr bytes.Buffer
	if wantOut {
		cmd.Stdout = &stdout
	}
	cmd.Stderr = &stderr
	if err := cmd.Run(); err != nil {
		return nil, strings.TrimSpace(stderr.String()), err
	}
	return stdout.Bytes(), "", nil
}

func isExistsError(err error) bool {
	if err == nil {
		return false
	}
	s := err.Error()
	return containsFold(s, "file exists") || containsFold(s, "already exists")
}

func isNotFoundError(err error) bool {
	if err == nil {
		return false
	}
	s := err.Error()
	return containsFold(s, "no such file") || containsFold(s, "does not exist") || containsFold(s, "not found")
}

func containsFold(s, substr string) bool {
	n := len(substr)
	if n == 0 {
		return true
	}
	if len(s) < n {
		return false
	}
	for i := 0; i <= len(s)-n; i++ {
		if strings.EqualFold(s[i:i+n], substr) {
			return true
		}
	}
	return false
}

func validMAC(s string) bool {
	if len(s) != 17 {
		return false
	}
	for i := 0; i < 17; i++ {
		c := s[i]
		if i%3 == 2 {
			if c != ':' {
				return false
			}
			continue
		}
		if !((c >= '0' && c <= '9') || (c >= 'A' && c <= 'F') || (c >= 'a' && c <= 'f')) {
			return false
		}
	}
	return true
}
