# Lane portal

Owned in `internal/server/`: `portal.go`, `user.go`, `voucher.go`, `voucher_print.go`, and the tests that exercise them.

This is the end-user hot path: every phone that joins the Wi-Fi hits it, often on a weak signal.

Focus:
- Client identification by IP/MAC: correct source IP (no trusting spoofable headers unless configured), stale ARP/lease entries, IPv6, two devices behind one IP.
- Captive-portal detection endpoints (Apple, Android, Windows probes) answer fast and correctly before and after login.
- Login, registration, voucher redemption, plan purchase start: atomic state changes (two taps → one redemption/one order), rate limits, validation of every form field.
- Per-request cost: DB queries per page, template execution, no per-request parsing/compiling, response sizes.
- Voucher print page: authz, bounded batch sizes.
- `user.go` (about 850 lines): error handling, redirects (no open redirect via `next`/`return` params), XSS in rendered values.
