-- Deleted spaces are kept for the trash retention period so they can be
-- restored. While deleted_at is set the space is hidden from lists, guards and
-- file routes; its files, keys, envelopes and grants stay untouched. The trash
-- job removes the row and the folder once the retention period has passed.
ALTER TABLE spaces ADD COLUMN deleted_at TEXT;
ALTER TABLE spaces ADD COLUMN deleted_by TEXT REFERENCES users(id) ON DELETE SET NULL;

CREATE INDEX idx_spaces_deleted_at ON spaces(deleted_at);
