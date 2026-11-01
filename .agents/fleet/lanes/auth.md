# Lane auth

Owned in `internal/server/`: `admin_2fa.go`, `admin_api_tokens.go`, `admin_sessions.go`, `cookies.go`, `csrf.go`, `security.go`, `user_2fa.go`, `user_backup_codes.go`, `user_forgot.go`, `user_trusted_devices.go`, `passgen.go`, and the tests that exercise them.

Focus:
- Sessions and cookies: HttpOnly/Secure/SameSite flags, session id rotation on login and privilege change (fixation), logout and "revoke all" actually invalidate server-side state, idle and absolute expiry.
- CSRF: every state-changing admin and user form/API is covered; token compare is constant-time; API-token requests are handled consistently.
- API tokens, backup codes, password-reset tokens, trusted-device tokens: stored hashed, compared in constant time, single-use where they should be, and single-use enforced atomically (two concurrent uses → exactly one succeeds).
- Brute force: login, 2FA, reset and backup-code endpoints are rate limited; limiter memory is bounded and expires entries.
- Security headers in `security.go` (CSP, frame options, referrer policy) fit a captive portal without breaking existing pages.
- Password generation and hashing parameters fit the router CPU (cost vs. login latency); measure before changing.
