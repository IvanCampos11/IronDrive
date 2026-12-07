-- When each file last passed an integrity check (manual "Check integrity" or
-- the background scan), so the file list and details panel can show it.
-- A check only counts while it's newer than the file's modified time: a file
-- that's been replaced since then shows as unchecked again.
CREATE TABLE file_checks (
    target_type TEXT NOT NULL,            -- 'library' | 'space'
    target_id   TEXT NOT NULL,            -- library or space id
    path        TEXT NOT NULL,            -- relative to the root
    checked_at  TEXT NOT NULL,            -- UTC, "YYYY-MM-DDTHH:MM:SSZ" (same format as file times)
    PRIMARY KEY (target_type, target_id, path)
);
