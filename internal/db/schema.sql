-- router-billing schema
-- Base schema; incremental column additions run in migrate.go.

CREATE TABLE IF NOT EXISTS users (
    id              INTEGER PRIMARY KEY AUTOINCREMENT,
    phone           TEXT NOT NULL UNIQUE,
    password_hash   TEXT NOT NULL,
    suspended       INTEGER NOT NULL DEFAULT 0,
    totp_secret     TEXT NOT NULL DEFAULT '',   -- empty = 2FA off; base32 = enrolled
    totp_pending    TEXT NOT NULL DEFAULT '',   -- base32 of an unconfirmed enrollment
    notify_expiry   INTEGER NOT NULL DEFAULT 1, -- 1 = receive expiry-reminder SMS; 0 = opted out
    created_at      DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP,
    updated_at      DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP
);

CREATE TABLE IF NOT EXISTS macs (
    id            INTEGER PRIMARY KEY AUTOINCREMENT,
    mac           TEXT NOT NULL UNIQUE,           -- AA:BB:CC:DD:EE:FF (uppercase)
    label         TEXT NOT NULL DEFAULT '',
    status        TEXT NOT NULL DEFAULT 'active', -- active | expired | blocked
    expires_at    DATETIME NOT NULL,
    user_id       INTEGER REFERENCES users(id) ON DELETE SET NULL,
    schedule_json TEXT NOT NULL DEFAULT '',      -- optional time-of-day restriction
    notes         TEXT NOT NULL DEFAULT '',      -- free-text support notes
    created_at    DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP,
    updated_at    DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP
);
CREATE INDEX IF NOT EXISTS idx_macs_expires        ON macs(expires_at);
CREATE INDEX IF NOT EXISTS idx_macs_status         ON macs(status);
CREATE INDEX IF NOT EXISTS idx_macs_status_expires ON macs(status, expires_at);
CREATE INDEX IF NOT EXISTS idx_macs_user           ON macs(user_id);

CREATE TABLE IF NOT EXISTS orders (
    id              INTEGER PRIMARY KEY AUTOINCREMENT,
    order_no        TEXT NOT NULL UNIQUE,
    mac             TEXT NOT NULL,
    plan            TEXT NOT NULL,
    days            INTEGER NOT NULL,
    amount_cents    INTEGER NOT NULL,
    status          TEXT NOT NULL DEFAULT 'pending',
    payment_method  TEXT NOT NULL,
    trade_no        TEXT NOT NULL DEFAULT '',
    user_id         INTEGER REFERENCES users(id) ON DELETE SET NULL,
    last_queried_at DATETIME,                  -- last upstream query timestamp
    paid_at         DATETIME,
    created_at      DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP
);
CREATE INDEX IF NOT EXISTS idx_orders_mac            ON orders(mac);
CREATE INDEX IF NOT EXISTS idx_orders_status         ON orders(status);
CREATE INDEX IF NOT EXISTS idx_orders_created        ON orders(created_at);
CREATE INDEX IF NOT EXISTS idx_orders_user           ON orders(user_id);
CREATE INDEX IF NOT EXISTS idx_orders_status_paid_at ON orders(status, paid_at);
CREATE INDEX IF NOT EXISTS idx_orders_status_created ON orders(status, created_at);

CREATE TABLE IF NOT EXISTS sessions (
    token       TEXT PRIMARY KEY,
    kind        TEXT NOT NULL DEFAULT 'admin', -- admin | user
    subject     TEXT NOT NULL DEFAULT '',      -- admin username or user phone
    user_id     INTEGER,                       -- set when kind='user'
    expires_at  DATETIME NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_sessions_kind    ON sessions(kind);
CREATE INDEX IF NOT EXISTS idx_sessions_user    ON sessions(kind, user_id);
CREATE INDEX IF NOT EXISTS idx_sessions_expires ON sessions(expires_at);

-- Live device tracking populated by sightings.Tracker.
CREATE TABLE IF NOT EXISTS device_sightings (
    mac         TEXT PRIMARY KEY,
    last_ip     TEXT NOT NULL DEFAULT '',
    hostname    TEXT NOT NULL DEFAULT '',
    first_seen  DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP,
    last_seen   DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP
);
CREATE INDEX IF NOT EXISTS idx_sightings_seen ON device_sightings(last_seen);

-- Vouchers (pre-generated redemption codes).
CREATE TABLE IF NOT EXISTS vouchers (
    id                INTEGER PRIMARY KEY AUTOINCREMENT,
    code              TEXT NOT NULL UNIQUE,           -- canonical dash-less code
    days              INTEGER NOT NULL,
    label             TEXT NOT NULL DEFAULT '',
    batch             TEXT NOT NULL DEFAULT '',
    expires_at        DATETIME,                       -- NULL = never expires
    redeemed_at       DATETIME,
    redeemed_by_mac   TEXT,
    redeemed_user_id  INTEGER REFERENCES users(id) ON DELETE SET NULL,
    revoked           INTEGER NOT NULL DEFAULT 0,
    created_at        DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP
);
CREATE INDEX IF NOT EXISTS idx_vouchers_batch    ON vouchers(batch);
CREATE INDEX IF NOT EXISTS idx_vouchers_redeemed ON vouchers(redeemed_at);

-- Hourly daily snapshot for dashboard trend lines (one row per UTC YYYY-MM-DD).
CREATE TABLE IF NOT EXISTS stats_daily (
    day               TEXT PRIMARY KEY,
    mac_total         INTEGER NOT NULL DEFAULT 0,
    mac_active        INTEGER NOT NULL DEFAULT 0,
    users_total       INTEGER NOT NULL DEFAULT 0,
    revenue_cents     INTEGER NOT NULL DEFAULT 0,
    paid_orders       INTEGER NOT NULL DEFAULT 0,
    snapshot_at       DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP
);

-- Plans overlay over config.yaml; deleting a DB row falls back to config.
CREATE TABLE IF NOT EXISTS plans (
    plan_key      TEXT PRIMARY KEY,
    label         TEXT NOT NULL,
    days          INTEGER NOT NULL,
    price_cents   INTEGER NOT NULL,
    sort_order    INTEGER NOT NULL DEFAULT 0,
    enabled       INTEGER NOT NULL DEFAULT 1,
    updated_at    DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP
);

-- TOTP trusted devices: 30-day per-browser token issued after 2FA verification
-- to skip repeat 2FA challenges (password verification still applies).
CREATE TABLE IF NOT EXISTS user_trusted_devices (
    id          INTEGER PRIMARY KEY AUTOINCREMENT,
    user_id     INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    token       TEXT NOT NULL UNIQUE,
    label       TEXT NOT NULL DEFAULT '',
    expires_at  DATETIME NOT NULL,
    last_seen   DATETIME NOT NULL,
    created_at  DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP
);
CREATE INDEX IF NOT EXISTS idx_trusted_user    ON user_trusted_devices(user_id);
CREATE INDEX IF NOT EXISTS idx_trusted_expires ON user_trusted_devices(expires_at);

-- TOTP backup codes: single-use bcrypt-hashed recovery codes; consumed rows retain used_at.
CREATE TABLE IF NOT EXISTS user_backup_codes (
    id          INTEGER PRIMARY KEY AUTOINCREMENT,
    user_id     INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    code_hash   TEXT NOT NULL,
    used_at     DATETIME,
    created_at  DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP
);
CREATE INDEX IF NOT EXISTS idx_backup_user ON user_backup_codes(user_id);
CREATE INDEX IF NOT EXISTS idx_backup_used ON user_backup_codes(used_at);

-- Password-reset codes issued via SMS (at most one active row per user, bcrypt-hashed).
CREATE TABLE IF NOT EXISTS password_resets (
    id          INTEGER PRIMARY KEY AUTOINCREMENT,
    user_id     INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    code_hash   TEXT NOT NULL,
    attempts    INTEGER NOT NULL DEFAULT 0,
    expires_at  DATETIME NOT NULL,
    created_at  DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP
);
CREATE INDEX IF NOT EXISTS idx_pwreset_user    ON password_resets(user_id);
CREATE INDEX IF NOT EXISTS idx_pwreset_expires ON password_resets(expires_at);

-- Audit log retained up to security.audit_log_keep rows.
CREATE TABLE IF NOT EXISTS audit_log (
    id          INTEGER PRIMARY KEY AUTOINCREMENT,
    at          DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP,
    actor       TEXT NOT NULL,
    action      TEXT NOT NULL,
    target      TEXT NOT NULL,
    detail      TEXT NOT NULL DEFAULT ''
);
CREATE INDEX IF NOT EXISTS idx_audit_at               ON audit_log(at);
CREATE INDEX IF NOT EXISTS idx_audit_action_target_at ON audit_log(action, target, at);

-- SMS delivery log: one row per outbound attempt via App.SendSMS, trimmed by purgeLoop.
CREATE TABLE IF NOT EXISTS sms_log (
    id         INTEGER PRIMARY KEY AUTOINCREMENT,
    sent_at    DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP,
    provider   TEXT NOT NULL,
    phone      TEXT NOT NULL,
    message    TEXT NOT NULL,
    success    INTEGER NOT NULL DEFAULT 0,
    error_msg  TEXT NOT NULL DEFAULT ''
);
CREATE INDEX IF NOT EXISTS idx_sms_sent_at         ON sms_log(sent_at);
CREATE INDEX IF NOT EXISTS idx_sms_phone           ON sms_log(phone);
CREATE INDEX IF NOT EXISTS idx_sms_success_sent_at ON sms_log(success, sent_at);

-- Webhook delivery log: one row per initial or retry HTTP attempt by notify.Notifier, trimmed by purgeLoop.
CREATE TABLE IF NOT EXISTS webhook_deliveries (
    id          INTEGER PRIMARY KEY AUTOINCREMENT,
    sent_at     DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP,
    event_type  TEXT NOT NULL,
    mac         TEXT NOT NULL DEFAULT '',
    attempt     INTEGER NOT NULL DEFAULT 0,
    status_code INTEGER NOT NULL DEFAULT 0,
    success     INTEGER NOT NULL DEFAULT 0,
    duration_ms INTEGER NOT NULL DEFAULT 0,
    error_msg   TEXT NOT NULL DEFAULT ''
);
CREATE INDEX IF NOT EXISTS idx_webhook_sent_at         ON webhook_deliveries(sent_at);
CREATE INDEX IF NOT EXISTS idx_webhook_success         ON webhook_deliveries(success);
CREATE INDEX IF NOT EXISTS idx_webhook_success_sent_at ON webhook_deliveries(success, sent_at);
CREATE INDEX IF NOT EXISTS idx_webhook_mac             ON webhook_deliveries(mac);
