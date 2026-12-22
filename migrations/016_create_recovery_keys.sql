-- Optional recovery keys. Each row is one extra copy of a key, wrapped under a
-- random recovery key that the person keeps on paper (it is never stored):
--   owner_type 'user'  → the account's X25519 private key (user_keys)
--   owner_type 'space' → the data key of a password-protected space
-- version 1: AES-256-GCM under HKDF-SHA256(recovery key, salt,
-- "irondrive/recovery/v1/" || owner_type || ":" || owner_id).
-- The existing password wraps are not changed by adding, replacing or
-- removing a row.
CREATE TABLE recovery_keys (
    owner_type   TEXT NOT NULL,
    owner_id     TEXT NOT NULL,
    version      INTEGER NOT NULL,
    salt         BLOB NOT NULL,
    wrapped_key  BLOB NOT NULL,
    created_by   TEXT REFERENCES users(id) ON DELETE SET NULL,
    created_at   TEXT NOT NULL DEFAULT (datetime('now')),
    last_used_at TEXT,
    PRIMARY KEY (owner_type, owner_id)
);

CREATE TRIGGER recovery_keys_drop_with_user AFTER DELETE ON users BEGIN
    DELETE FROM recovery_keys WHERE owner_type = 'user' AND owner_id = OLD.id;
END;

CREATE TRIGGER recovery_keys_drop_with_space AFTER DELETE ON spaces BEGIN
    DELETE FROM recovery_keys WHERE owner_type = 'space' AND owner_id = OLD.id;
END;
