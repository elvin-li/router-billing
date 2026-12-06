// Package dnsmasq parses OpenWrt's /tmp/dhcp.leases file to map MAC addresses to hostnames.
package dnsmasq

import (
	"bufio"
	"os"
)

// Lease represents one DHCP lease entry.
type Lease struct {
	MAC      string // uppercase AA:BB:CC:DD:EE:FF
	IP       string
	Hostname string
}

// DefaultLeasesPath is the standard dnsmasq lease file path on OpenWrt.
const DefaultLeasesPath = "/tmp/dhcp.leases"

// LoadLeases parses a dnsmasq leases file ("<expire-epoch> <mac> <ip> <hostname> <client-id>").
// Returns nil, nil if path does not exist.
func LoadLeases(path string) ([]Lease, error) {
	f, err := os.Open(path)
	if err != nil {
		if os.IsNotExist(err) {
			return nil, nil
		}
		return nil, err
	}
	defer f.Close()

	var out []Lease
	sc := bufio.NewScanner(f)
	for sc.Scan() {
		macB, ipB, hostB, ok := parseLeaseLine(sc.Bytes())
		if !ok {
			continue
		}
		var host string
		if !(len(hostB) == 1 && hostB[0] == '*') {
			host = string(hostB)
		}
		out = append(out, Lease{
			MAC:      upperASCII(macB),
			IP:       string(ipB),
			Hostname: host,
		})
	}
	return out, sc.Err()
}

// HostnameByMAC reads path and returns a map of uppercase MAC to non-empty hostname.
func HostnameByMAC(path string) map[string]string {
	m := make(map[string]string)
	if path == "" {
		return m
	}
	f, err := os.Open(path)
	if err != nil {
		return m
	}
	defer f.Close()

	sc := bufio.NewScanner(f)
	for sc.Scan() {
		macB, _, hostB, ok := parseLeaseLine(sc.Bytes())
		if !ok || len(hostB) == 0 || (len(hostB) == 1 && hostB[0] == '*') {
			continue
		}
		m[upperASCII(macB)] = string(hostB)
	}
	return m
}

func parseLeaseLine(b []byte) (mac, ip, host []byte, ok bool) {
	_, rest := nextByteField(b) // expire-epoch
	if len(rest) == 0 {
		return nil, nil, nil, false
	}
	mac, rest = nextByteField(rest)
	ip, rest = nextByteField(rest)
	host, _ = nextByteField(rest)
	if len(mac) == 0 || len(ip) == 0 || len(host) == 0 {
		return nil, nil, nil, false
	}
	return mac, ip, host, true
}

func nextByteField(b []byte) (field, rest []byte) {
	i := 0
	for i < len(b) && (b[i] == ' ' || b[i] == '\t' || b[i] == '\r') {
		i++
	}
	b = b[i:]
	j := 0
	for j < len(b) && b[j] != ' ' && b[j] != '\t' && b[j] != '\r' {
		j++
	}
	return b[:j], b[j:]
}

func upperASCII(b []byte) string {
	var stack [32]byte
	buf := stack[:0]
	if len(b) > len(stack) {
		buf = make([]byte, 0, len(b))
	}
	for _, c := range b {
		if c >= 'a' && c <= 'z' {
			c -= 'a' - 'A'
		}
		buf = append(buf, c)
	}
	return string(buf)
}
