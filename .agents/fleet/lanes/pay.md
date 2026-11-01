# Lane pay

Owned: `internal/pay/**`, `internal/server/pay.go`, `internal/server/receipt.go`, and the server tests that exercise them.

This is money. Be conservative: change protocol handling only for a verified bug, and prove each change with a test.

Focus:
- Notify/callback handling: signature verification happens before any state change; amount and app/merchant id are compared with the stored order; replayed or duplicate notifies are idempotent (exactly one credit) even when two arrive concurrently. The winner must be decided atomically in the DB (conditional UPDATE + RowsAffected, or a transaction); if that needs a new db helper, append `REQUEST db:`.
- Order state machine: pending → paid → fulfilled; expired/cancelled orders cannot be paid into service time without the defined path; stale order cleanup races.
- Outbound HTTP to WeChat/Alipay: client timeouts, body size limits on responses and on incoming notify bodies, `resp.Body.Close`, no secrets or full signatures in logs.
- Money arithmetic in integer cents; no float rounding in amounts sent or compared.
- Receipt rendering: user can only see their own receipt; no XSS.
- Never call real payment endpoints; use the existing fakes/test servers.
