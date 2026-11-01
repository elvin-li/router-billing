# Lane admin-ui

Owned in `internal/server/`: `admin.go`, `admin_extra.go`, `admin_charts.go`, `admin_digest.go`, `admin_backup.go`, `admin_maintenance.go`, `admin_plans.go`, `admin_schedule.go`, `admin_ssid.go`, `human.go`, and the tests that exercise them (many `admin_*_test.go` files).

Templates in `web/templates` belong to the `web` lane; do not rename or remove template data fields.

Focus:
- Authz and CSRF on every admin HTML handler and form post.
- Dashboard, charts, digest and audit pages: query count per page load, aggregates computed in SQL vs. in Go, unbounded result sets, repeated work per request.
- Backup download/restore: path traversal, size limits, restoring a corrupt or foreign DB, restore while the app is running (connections, WAL), audit entries.
- Maintenance actions (cancel stale, cleanup, SSID changes): idempotent, confirm success before writing audit entries, shell/UCI values validated (coordinate with `netenforce` for scripts).
- `human.go` formatting helpers: correct units and rounding, no panics on edge values.
