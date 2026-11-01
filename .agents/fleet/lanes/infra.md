# Lane infra

Owned: `internal/notify/**`, `internal/sms/**`, `internal/totp/**`, `internal/config/**`, `cmd/router-billing/**`, `config.example.yaml`, `internal/server/sms_init.go`, `internal/server/sms_log.go`, `internal/server/admin_sms.go`, `internal/server/admin_webhook_log.go`, and their tests.

Focus:
- Webhook and SMS senders: HTTP client timeouts, bounded retry with backoff, bounded queues (no unbounded goroutine per event), shutdown drains or drops cleanly, SSRF-relevant URL validation for admin-configured endpoints, no secrets in logs.
- TOTP: constant-time compare, window size, replay of a code within its window, base32 handling.
- Config: validation of every key with clear errors, safe defaults, `--check-config` accuracy, no key renames (config.example.yaml stays compatible).
- `cmd/router-billing`: startup order, signal handling and graceful shutdown order (stop accepting HTTP, stop scheduler, flush, close DB), exit codes, the totpgen and logjson helpers. `internal/server/server.go` belongs to the `runtime` lane; coordinate through the ledger if shutdown needs changes there.
