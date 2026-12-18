-- Permanent IDs for files and folders. The files themselves live on disk and
-- are addressed by path; this table gives each path an ID that follows the
-- entry when it is renamed or moved, so API clients can tell a rename from a
-- delete plus a new file. Rows are created the first time an entry is listed
-- or looked up through the API.
CREATE TABLE entry_ids (
    id          TEXT PRIMARY KEY,         -- UUID
    target_type TEXT NOT NULL,            -- 'library' | 'space'
    target_id   TEXT NOT NULL,            -- library or space id
    path        TEXT NOT NULL,            -- relative to the root, no leading slash
    is_dir      INTEGER NOT NULL,
    created_at  TEXT NOT NULL DEFAULT (strftime('%Y-%m-%dT%H:%M:%SZ', 'now')),
    UNIQUE (target_type, target_id, path)
);
