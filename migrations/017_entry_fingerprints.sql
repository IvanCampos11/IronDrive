-- Revisions and content fingerprints for entries (#99).
--
-- An entry's etag is derived from its ID, parent, name and on-disk metadata.
-- Folders also include `revision`, which goes up whenever anything below
-- them changes through IronDrive, so a folder's etag changes when its
-- contents do. The root of a library or space has no entry_ids row; its
-- revision lives in root_revisions.
--
-- content_sha256 is the plaintext SHA-256 of a file, recorded when it is
-- written (or computed on request). It only counts while hashed_stamp still
-- matches the file on disk ("size:mtime_ns:inode"), so a file changed in any
-- other way shows no hash instead of a wrong one.
ALTER TABLE entry_ids ADD COLUMN revision INTEGER NOT NULL DEFAULT 0;
ALTER TABLE entry_ids ADD COLUMN content_sha256 TEXT;
ALTER TABLE entry_ids ADD COLUMN hashed_stamp TEXT;

CREATE TABLE root_revisions (
    target_type TEXT NOT NULL,            -- 'library' | 'space'
    target_id   TEXT NOT NULL,            -- library or space id
    revision    INTEGER NOT NULL DEFAULT 0,
    PRIMARY KEY (target_type, target_id)
);
