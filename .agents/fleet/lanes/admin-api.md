# Lane admin-api

Owned: `internal/server/api_admin.go` (about 2,200 lines) and the tests that exercise it (`api_admin*_test.go`, and other `*_test.go` files that only hit `/api/admin/...` routes).

Do not split the file or reorganize it; fix findings in place.

Focus:
- Authn/authz on every route, including API-token scopes if they exist; read-only vs. mutating checks.
- Input validation: ids, pagination (`limit` capped, `offset` non-negative), date ranges, sort keys mapped through allow-lists (never interpolated into SQL), body size limits, JSON decoding with unknown/oversized input.
- Query cost: N+1 loops, full-table loads filtered in Go, aggregates recomputed per request. Request indexes or helpers from the `db` lane via the ledger.
- Consistent error responses and status codes without leaking internal errors; audit log entries written for every mutation, and written only after it succeeded.
- Concurrency of mutations (e.g. two admins editing the same plan/user), transactions where multi-step.
