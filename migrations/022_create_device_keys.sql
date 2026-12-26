-- E2EE devices (docs/design/e2ee.md §7.5, §11.2).
--
-- An E2EE device is a #100 device token plus the device's public keys, a
-- certificate signed by the account key, and a device slot (e2ee_slots kind
-- 1, recipient_id = device ID). The private keys never leave the device.
-- kind 'app' is the desktop app, which counts towards a recovery path;
-- 'browser' is a remembered browser, which doesn't (§11).
-- cert_key_version is the account bundle whose key signed the certificate.
CREATE TABLE device_keys (
    device_id        TEXT PRIMARY KEY REFERENCES devices(id) ON DELETE CASCADE,
    user_id          TEXT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    kind             TEXT NOT NULL,                -- 'app' | 'browser'
    sig_alg          INTEGER NOT NULL,
    sig_pub          BLOB NOT NULL,
    kem_id           INTEGER NOT NULL,
    kem_pub          BLOB NOT NULL,
    cert_name        TEXT NOT NULL,
    cert_created_at  INTEGER NOT NULL,
    cert_key_version INTEGER NOT NULL,
    cert_signature   BLOB NOT NULL,
    created_at       TEXT NOT NULL DEFAULT (strftime('%Y-%m-%dT%H:%M:%SZ', 'now'))
);
CREATE INDEX device_keys_by_user ON device_keys (user_id);

-- Pairing a pending device (§11.2), commit–reveal:
--   committed: the new device posted SHA-256("irondrive/v1/pairing-commit" ‖
--              keys ‖ R);
--   nonce:     an approving client posted N (once: one guess per attempt);
--   revealed:  the new device revealed its keys and R, matching the
--              commitment.
-- Both screens then show the six digits from keys, R and N; the approving
-- client (the one whose token hash is approver_token) seals the ARK to the
-- device and signs its certificate. One open pairing per device; a pairing
-- lasts a few minutes.
CREATE TABLE device_pairings (
    id             TEXT PRIMARY KEY,
    device_id      TEXT NOT NULL REFERENCES devices(id) ON DELETE CASCADE,
    user_id        TEXT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    kind           TEXT NOT NULL,
    commitment     BLOB NOT NULL,
    nonce          BLOB,
    approver_token TEXT,
    sig_alg        INTEGER,
    sig_pub        BLOB,
    kem_id         INTEGER,
    kem_pub        BLOB,
    r              BLOB,
    state          TEXT NOT NULL,                  -- 'committed' | 'nonce' | 'revealed'
    created_at     TEXT NOT NULL DEFAULT (strftime('%Y-%m-%dT%H:%M:%SZ', 'now')),
    expires_at     TEXT NOT NULL
);
CREATE UNIQUE INDEX device_pairings_one_per_device ON device_pairings (device_id);
