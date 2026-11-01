# Lane netenforce

Owned: `internal/firewall/**`, `internal/arp/**`, `internal/dnsmasq/**`, `internal/sightings/**`, `internal/walledgarden/**`, `deploy/openwrt/**` (shell scripts, init.d, uci-defaults, ipk control files).

Focus:
- Argument/shell injection: every MAC, IP, interface name or domain that reaches `exec` or a script must be validated or passed as a separate argv element, never through `sh -c` string building.
- Exec cost on the router: per-client `nft`/`iptables` invocations that could be one batched `nft -f -` transaction; repeated full-ruleset dumps; counter parsing allocations. Back claims with a count of execs per sync or a benchmark using the existing fakes.
- Idempotent sync: re-running a sync after a crash or partial failure converges; rule state cached in Go matches the kernel after errors; concurrent sync calls are serialized.
- Parsers (`/proc/net/arp`, dnsmasq leases, nft JSON/counters): malformed lines, IPv6, incomplete entries, case of MACs.
- Shell scripts run under BusyBox ash on OpenWrt: no bashisms, quoting, `set -e` pitfalls, idempotent install/uninstall, safe firewall reload. Check with `sh -n` and, if installed, `shellcheck -s sh`. Do not execute them on this Mac.
