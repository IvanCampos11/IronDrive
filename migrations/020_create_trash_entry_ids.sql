-- Entry IDs of items in the trash.
--
-- When an entry is moved to the trash, its entry_ids rows (and those of
-- everything below it) move here, so restoring it brings the same IDs back
-- and sync clients see a restore instead of a delete plus a new entry.
-- rel_path is relative to the trashed item ('' for the item itself). Rows go
-- with their trash item.
CREATE TABLE trash_entry_ids (
    trash_id       TEXT NOT NULL REFERENCES trash_items(id) ON DELETE CASCADE,
    rel_path       TEXT NOT NULL,
    id             TEXT NOT NULL,
    is_dir         INTEGER NOT NULL,
    revision       INTEGER NOT NULL DEFAULT 0,
    content_sha256 TEXT,
    hashed_stamp   TEXT,
    PRIMARY KEY (trash_id, rel_path)
);
