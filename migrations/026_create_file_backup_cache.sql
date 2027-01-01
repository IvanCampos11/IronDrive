-- What the file backup (docs/design/file-backups.md §3) has already hashed,
-- so unchanged files are only stat'ed. `path` is relative to the data folder.
-- Only a cache, and the last good copy of a file that later turns out to be
-- damaged: losing it costs a rehash.
CREATE TABLE file_backup_cache (
    path       TEXT PRIMARY KEY,
    size       INTEGER NOT NULL,
    mtime_ns   INTEGER NOT NULL,
    inode      INTEGER NOT NULL,
    sha256     TEXT NOT NULL,      -- lowercase hex
    checked_at INTEGER NOT NULL    -- Unix seconds, when it was last hashed
);
