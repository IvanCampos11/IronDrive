-- Per-device API tokens (#100).
--
-- A device ("Laptop", "IronDrive Desktop on work-pc") has one long-lived
-- bearer token, created by signing in from an app or from Settings. Only
-- the SHA-256 of the token is stored, as for sessions. Device tokens don't
-- expire; they are revoked one by one, or all at once when the password is
-- reset.
--
-- `state` is 'active'. 'pending' is reserved for end-to-end encrypted
-- accounts, where a new device signs in first and is approved by another
-- one (docs/design/e2ee.md §11.2); a pending token is refused everywhere
-- else.
CREATE TABLE devices (
    id           TEXT PRIMARY KEY,
    user_id      TEXT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    name         TEXT NOT NULL,
    token_hash   TEXT NOT NULL UNIQUE,
    state        TEXT NOT NULL DEFAULT 'active',  -- 'active' | 'pending'
    created_via  TEXT NOT NULL,                   -- 'login' | 'settings'
    created_at   TEXT NOT NULL DEFAULT (strftime('%Y-%m-%dT%H:%M:%SZ', 'now')),
    last_used_at TEXT
);
CREATE INDEX devices_by_user ON devices (user_id);

-- Hashes of revoked device tokens, so an app is told "this device was
-- signed out" (401 token_revoked) rather than a plain 401. Pruned after a
-- while.
CREATE TABLE revoked_device_tokens (
    token_hash TEXT PRIMARY KEY,
    user_id    TEXT NOT NULL,
    revoked_at TEXT NOT NULL DEFAULT (strftime('%Y-%m-%dT%H:%M:%SZ', 'now'))
);

CREATE TRIGGER revoked_device_tokens_user_deleted AFTER DELETE ON users
BEGIN
    DELETE FROM revoked_device_tokens WHERE user_id = OLD.id;
END;
