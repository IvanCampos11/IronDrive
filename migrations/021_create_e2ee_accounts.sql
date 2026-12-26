-- End-to-end encrypted accounts (docs/design/e2ee.md §4.1, §4.2, §11).
--
-- Nothing here is a secret. Keys are made on the client; the server stores
-- public keys, signed slot rows and ciphertext, and checks shapes and
-- signatures. IDs are hyphenated lowercase UUIDs, as in `users`; a nil ID in
-- a signed record is stored as the nil UUID. Times in signed records are Unix
-- seconds (INTEGER), other times RFC 3339 text in UTC.

-- One row per account that turned on E2EE.
--   login 'client': the login password goes through the client's KDF and
--     the server stores an Argon2id hash of the derived auth key in
--     users.password_hash (§11.3).
--   login 'server': two-password mode, the login password stays server-side
--     and only the E2EE password goes through the client.
-- kdf_salt is the salt of the password slot (and of the login, for 'client').
-- no_recovery_at records the explicit "no recovery" choice (§18);
-- recovery_needed is set when the last recovery path went away on its own.
CREATE TABLE e2ee_accounts (
    user_id         TEXT PRIMARY KEY REFERENCES users(id) ON DELETE CASCADE,
    login           TEXT NOT NULL,                 -- 'client' | 'server'
    kdf_version     INTEGER NOT NULL,
    kdf_salt        BLOB NOT NULL,
    ark_version     INTEGER NOT NULL,
    key_version     INTEGER NOT NULL,
    no_recovery_at  TEXT,
    recovery_needed INTEGER NOT NULL DEFAULT 0,
    created_at      TEXT NOT NULL DEFAULT (strftime('%Y-%m-%dT%H:%M:%SZ', 'now')),
    updated_at      TEXT NOT NULL DEFAULT (strftime('%Y-%m-%dT%H:%M:%SZ', 'now'))
);

-- Public key bundles by key version (§4.2), each signed by its own key, with
-- a continuity signature from the previous version's key. enc_private is the
-- account's two private seeds wrapped under the ARK of ark_version (wrap
-- kinds 7 and 8, §4.10).
CREATE TABLE e2ee_bundles (
    user_id        TEXT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    key_version    INTEGER NOT NULL,
    sig_alg        INTEGER NOT NULL,
    sig_pub        BLOB NOT NULL,
    kem_id         INTEGER NOT NULL,
    kem_pub        BLOB NOT NULL,
    created_at     INTEGER NOT NULL,
    signature      BLOB NOT NULL,
    continuity_sig BLOB,
    ark_version    INTEGER NOT NULL,
    enc_private    BLOB NOT NULL,
    PRIMARY KEY (user_id, key_version)
);

-- Slots (§4.1): the ways to open the ARK. The columns are the fields of the
-- signed slot row (§4.10), so the signature can be checked again at any
-- time. kind: 1 device, 2 password, 3 recovery, 4 contact, 5 organisation.
CREATE TABLE e2ee_slots (
    slot_id               TEXT PRIMARY KEY,
    user_id               TEXT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    kind                  INTEGER NOT NULL,
    ark_version           INTEGER NOT NULL,
    recipient_id          TEXT NOT NULL,
    recipient_key_version INTEGER NOT NULL,
    kem_id                INTEGER NOT NULL,
    sealed_ark            BLOB NOT NULL,
    created_by_device     TEXT NOT NULL,
    signature             BLOB NOT NULL,
    created_at            TEXT NOT NULL DEFAULT (strftime('%Y-%m-%dT%H:%M:%SZ', 'now'))
);
CREATE INDEX e2ee_slots_by_user ON e2ee_slots (user_id, kind);
-- At most one password slot and one recovery slot per ARK version.
CREATE UNIQUE INDEX e2ee_slots_one_password ON e2ee_slots (user_id, ark_version) WHERE kind = 2;
CREATE UNIQUE INDEX e2ee_slots_one_recovery ON e2ee_slots (user_id, ark_version) WHERE kind = 3;

-- Recovery key v2 (§11.1): owner_type 'e2ee_account', version 2. The key is
-- made on the client; the row keeps its public keys (X-Wing, Ed25519) and
-- the recovery slot's seal in wrapped_key. The recovery ID is the recovery
-- slot's recipient_id.
ALTER TABLE recovery_keys ADD COLUMN public_key BLOB;
ALTER TABLE recovery_keys ADD COLUMN signing_public_key BLOB;

CREATE TRIGGER recovery_keys_drop_with_e2ee_user AFTER DELETE ON users BEGIN
    DELETE FROM recovery_keys WHERE owner_type = 'e2ee_account' AND owner_id = OLD.id;
END;

-- Challenges for signing in with a recovery key, used once and only for a
-- few minutes. verified_at is set once the recovery key's signature checked
-- out; only then is the recovery slot handed out and recovery finished.
-- Names without a recovery key get a row too, with user_id NULL, so both
-- answers cost the same write; such a row never verifies.
CREATE TABLE e2ee_recovery_challenges (
    id          TEXT PRIMARY KEY,
    user_id     TEXT REFERENCES users(id) ON DELETE CASCADE,
    recovery_id TEXT NOT NULL,
    ark_version INTEGER NOT NULL,
    challenge   BLOB NOT NULL,
    verified_at TEXT,
    expires_at  TEXT NOT NULL
);

-- The account's security log (§11.2, §11.4): new devices, recoveries,
-- password and slot changes. Every device of the account shows it.
CREATE TABLE e2ee_security_events (
    id         TEXT PRIMARY KEY,
    user_id    TEXT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    kind       TEXT NOT NULL,
    device_id  TEXT,
    created_at TEXT NOT NULL DEFAULT (strftime('%Y-%m-%dT%H:%M:%SZ', 'now'))
);
CREATE INDEX e2ee_security_events_by_user ON e2ee_security_events (user_id, created_at);
