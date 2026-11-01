# Lane db

Owned: `internal/db/**` (db.go, migrate.go, schema.sql and tests). You are the only lane that may change the schema or add migrations.

Focus:
- Every query used by the app: run `EXPLAIN QUERY PLAN` against a DB built from schema.sql + migrations; add indexes (additive migration) where a hot query scans a table. Hot paths: portal/session lookups by MAC/IP, active-session sweeps by the scheduler, order lookups by out_trade_no, dashboard aggregates, audit log filters.
- SQLite settings for a router: WAL, busy_timeout, synchronous level, foreign_keys, connection pool sizing (`SetMaxOpenConns`) for modernc sqlite, so concurrent requests do not get SQLITE_BUSY.
- Multi-statement writes that must be atomic (redeem voucher, fulfil order, extend session, revoke): transactions, or a single conditional UPDATE whose RowsAffected decides the winner.
- `rows.Close`, `rows.Err`, scan errors, `sql.ErrNoRows` handling, prepared statements reused in hot loops.
- Migrations idempotent and safe to re-run on an existing router DB; never rewrite existing migrations.
- Serve `REQUEST db:` lines from other lanes in the ledger (new index, new query helper). Keep existing function signatures stable; add new functions instead of changing callers in other lanes.
