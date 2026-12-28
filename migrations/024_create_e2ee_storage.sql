-- End-to-end encrypted files (docs/design/e2ee.md §5–§7, §14, §17) on the
-- entries/versions/blobs model of docs/design/storage-safety.md §6.
--
-- The database is the source of truth for the tree. File contents are
-- immutable objects in a blob store under random keys; nothing rewrites one
-- in place. The server never sees a name or a key: names are encrypted, and
-- every key is wrapped (§4.6) or sealed (§4.7) by clients. Server-encrypted
-- libraries and spaces don't use any of this and keep the path layout.
--
-- IDs are hyphenated lowercase UUIDs. Times are RFC 3339 text in UTC.
-- Key chain records (§5.2) are stored as their 117 bytes, exactly as they
-- appear in blob headers.

-- Objects in a blob store. A row is added once the object is durable, with
-- the size and SHA-256 the server counted itself. `released_at` (with a
-- reason) marks an object nothing needs any more; only then may garbage
-- collection delete it, after a grace period, and only after checking again,
-- in the same transaction, that nothing references it (storage-safety rules
-- 2 and 3). Objects without a row are reported, never deleted.
CREATE TABLE blobs (
    id             TEXT PRIMARY KEY,
    store          TEXT NOT NULL,                -- blob store name ('local')
    key            TEXT NOT NULL,                -- object key in that store
    kind           TEXT NOT NULL,                -- 'content' | 'keyring'
    owner_type     TEXT NOT NULL,                -- 'e2ee_library' | 'e2ee_account'
    owner_id       TEXT NOT NULL,
    size           INTEGER NOT NULL,
    sha256         TEXT NOT NULL,                -- lowercase hex
    created_at     TEXT NOT NULL DEFAULT (strftime('%Y-%m-%dT%H:%M:%SZ', 'now')),
    released_at    TEXT,
    release_reason TEXT,
    UNIQUE (store, key)
);
CREATE INDEX blobs_by_owner ON blobs (owner_type, owner_id);
CREATE INDEX blobs_released ON blobs (released_at) WHERE released_at IS NOT NULL;

-- An account's end-to-end encrypted personal library (§4.3, §15.3). It sits
-- next to the server-encrypted library, which doesn't change. `epoch` is
-- the current version of its root key; every write must use key versions
-- made in this epoch (§4.4).
CREATE TABLE e2ee_libraries (
    id         TEXT PRIMARY KEY,
    user_id    TEXT NOT NULL UNIQUE REFERENCES users(id),
    epoch      INTEGER NOT NULL DEFAULT 1,
    revision   INTEGER NOT NULL DEFAULT 0,
    created_at TEXT NOT NULL DEFAULT (strftime('%Y-%m-%dT%H:%M:%SZ', 'now'))
);

-- The library's root key, one row per epoch, wrapped by the account root
-- key: a kind 2 chain record with child = (library, epoch) and parent =
-- (user, ARK version). "Secure my account" wraps every epoch again under the
-- new ARK in the same transaction that replaces the slots.
CREATE TABLE e2ee_library_keys (
    library_id  TEXT NOT NULL REFERENCES e2ee_libraries(id),
    epoch       INTEGER NOT NULL,
    ark_version INTEGER NOT NULL,
    record      BLOB NOT NULL,
    created_at  TEXT NOT NULL DEFAULT (strftime('%Y-%m-%dT%H:%M:%SZ', 'now')),
    PRIMARY KEY (library_id, epoch)
);

-- Files and folders. `parent_id` is a folder's entry ID, or the library ID
-- for top-level entries. `enc_name` is encrypted under `name_key_version`
-- of the parent's key (§6.1); `name_mac` keeps names unique among the live
-- entries of a folder (§6.2). `revision` changes on every change to the
-- entry, and for folders on every change below them (folder etags).
-- `deleted_at` is set on the entry that was moved to the trash; what's
-- below it keeps its rows and comes back with it.
CREATE TABLE e2ee_entries (
    id                 TEXT PRIMARY KEY,
    container_type     TEXT NOT NULL,            -- 'e2ee_library' ('space' from slice 5)
    container_id       TEXT NOT NULL,
    parent_id          TEXT NOT NULL,
    kind               TEXT NOT NULL,            -- 'file' | 'folder'
    enc_name           BLOB NOT NULL,
    name_key_version   INTEGER NOT NULL,
    name_mac           BLOB NOT NULL,
    current_version_id TEXT,
    revision           INTEGER NOT NULL DEFAULT 0,
    created_by         TEXT REFERENCES users(id),
    created_at         TEXT NOT NULL DEFAULT (strftime('%Y-%m-%dT%H:%M:%SZ', 'now')),
    deleted_at         TEXT,
    deleted_by         TEXT REFERENCES users(id)
);
CREATE INDEX e2ee_entries_children ON e2ee_entries (parent_id);
CREATE INDEX e2ee_entries_container ON e2ee_entries (container_type, container_id);
CREATE INDEX e2ee_entries_trash ON e2ee_entries (deleted_at) WHERE deleted_at IS NOT NULL;
CREATE UNIQUE INDEX e2ee_entries_live_name ON e2ee_entries (parent_id, name_mac)
    WHERE deleted_at IS NULL;

-- Key versions of folders and files (§4.3): each one a kind 2 chain record
-- wrapping (node, key_version) under a version of its parent's key. `epoch`
-- is the container's epoch when it was made (§4.4). Rows are only added:
-- a move adds a version wrapped under the new parent.
CREATE TABLE e2ee_node_keys (
    node_id            TEXT NOT NULL,
    key_version        INTEGER NOT NULL,
    parent_id          TEXT NOT NULL,
    parent_key_version INTEGER NOT NULL,
    epoch              INTEGER NOT NULL,
    record             BLOB NOT NULL,
    created_at         TEXT NOT NULL DEFAULT (strftime('%Y-%m-%dT%H:%M:%SZ', 'now')),
    PRIMARY KEY (node_id, key_version)
);

-- File versions. `key_record` is the kind 1 chain record wrapping the
-- version key under `file_key_version` of the entry's key, `enc_meta` the
-- encrypted metadata (§6.3), `author_sig` the author's signature over the
-- version record (§7.6). `state` 'conflict' is an upload whose `If-Match`
-- didn't hold: kept, never current until a client picks it (§7.2).
-- `source_entry_id`/`source_version_id` are set for a copy or restore that
-- reuses another version's blob (§7.3): the IDs the blob header carries,
-- kept even after that version is gone. `deleted_at` is set when a
-- non-current version is moved to the trash.
CREATE TABLE e2ee_versions (
    id                  TEXT PRIMARY KEY,
    entry_id            TEXT NOT NULL REFERENCES e2ee_entries(id),
    blob_id             TEXT NOT NULL REFERENCES blobs(id),
    size                INTEGER NOT NULL,        -- ciphertext bytes
    sha256              TEXT NOT NULL,           -- ciphertext SHA-256, lowercase hex
    enc_meta            BLOB NOT NULL,
    key_record          BLOB NOT NULL,
    file_key_version    INTEGER NOT NULL,
    state               TEXT NOT NULL,           -- 'ok' | 'conflict'
    previous_version_id TEXT,
    source_entry_id     TEXT,
    source_version_id   TEXT,
    author_id           TEXT NOT NULL REFERENCES users(id),
    author_key_version  INTEGER NOT NULL,
    device_id           TEXT,
    author_sig          BLOB NOT NULL,
    created_at          TEXT NOT NULL DEFAULT (strftime('%Y-%m-%dT%H:%M:%SZ', 'now')),
    deleted_at          TEXT
);
CREATE INDEX e2ee_versions_by_entry ON e2ee_versions (entry_id, created_at);
CREATE INDEX e2ee_versions_by_blob ON e2ee_versions (blob_id);

-- Upload sessions (§7.1). Transport chunks are byte ranges of the
-- ciphertext, staged on local disk until the commit assembles them into one
-- blob. `size` is the ciphertext size declared at the start; quota is
-- reserved for it until the session ends. After assembly `blob_id` holds
-- the staged blob, so a commit refused with `name_taken` can be retried
-- without uploading again. State: 'uploading' → 'assembled' → 'committed',
-- or 'released' (cancelled or expired; its blob, if any, is released too).
CREATE TABLE e2ee_uploads (
    id           TEXT PRIMARY KEY,
    user_id      TEXT NOT NULL REFERENCES users(id),
    container_id TEXT NOT NULL,
    entry_id     TEXT NOT NULL,
    version_id   TEXT NOT NULL UNIQUE,
    size         INTEGER NOT NULL,
    chunk_size   INTEGER NOT NULL,
    state        TEXT NOT NULL,
    blob_id      TEXT REFERENCES blobs(id),
    created_at   TEXT NOT NULL DEFAULT (strftime('%Y-%m-%dT%H:%M:%SZ', 'now')),
    expires_at   TEXT NOT NULL
);
CREATE INDEX e2ee_uploads_by_user ON e2ee_uploads (user_id, state);
CREATE INDEX e2ee_uploads_expiry ON e2ee_uploads (state, expires_at);

-- Transport chunks received, with the SHA-256 the server computed. A chunk
-- counts as received only once it's durable and has a row here; `file` is
-- its staging file name.
CREATE TABLE e2ee_upload_chunks (
    upload_id TEXT NOT NULL REFERENCES e2ee_uploads(id) ON DELETE CASCADE,
    idx       INTEGER NOT NULL,
    size      INTEGER NOT NULL,
    sha256    TEXT NOT NULL,
    file      TEXT NOT NULL,
    PRIMARY KEY (upload_id, idx)
);

-- Keyring objects (§14): a copy of an account's public key rows (bundles,
-- slots, device certificates, the recovery key's public parts, library root
-- keys), written to the blob store whenever they change, so a blob store
-- whose database is lost can still be opened with the recovery key or a
-- device. No secrets. Older ones are released after newer ones exist.
CREATE TABLE e2ee_keyrings (
    owner_id   TEXT NOT NULL,                    -- user ID
    seq        INTEGER NOT NULL,
    blob_id    TEXT NOT NULL REFERENCES blobs(id),
    digest     TEXT NOT NULL,                    -- SHA-256 of the content, hex
    created_at TEXT NOT NULL DEFAULT (strftime('%Y-%m-%dT%H:%M:%SZ', 'now')),
    PRIMARY KEY (owner_id, seq)
);

-- This server's ID. Each blob store holds a marker object with it, and the
-- server refuses to start when the marker names another server (like the
-- data folder check of #107), so a wrong mount or bucket is never treated
-- as an empty store.
INSERT OR IGNORE INTO server_config (key, value)
VALUES ('instance_id', CAST(lower(hex(randomblob(16))) AS BLOB));
