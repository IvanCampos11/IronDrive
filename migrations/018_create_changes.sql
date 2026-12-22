-- Change feed for sync clients (#98).
--
-- Every change to an entry through IronDrive adds a row naming the entry by
-- ID. The feed reports each changed entry once, as it is now, so a row only
-- says "look at this entry again". Rows for space access ('user' target) say
-- that a space appeared in or disappeared from a user's feed.
--
-- `token` is random per row. A cursor carries the seq and token of the row
-- it stops at, so a cursor from before a database restore, or one whose row
-- was pruned, is refused instead of silently skipping changes.
CREATE TABLE changes (
    seq         INTEGER PRIMARY KEY AUTOINCREMENT,
    target_type TEXT NOT NULL,            -- 'library' | 'space' | 'user' | 'server'
    target_id   TEXT NOT NULL,            -- library or space id; user id for 'user'
    entry_id    TEXT NOT NULL,            -- entry id; space id for 'user'
    kind        TEXT NOT NULL,            -- 'changed' | 'deleted' | 'space_added' | 'space_removed' | 'start'
    token       TEXT NOT NULL,
    created_at  TEXT NOT NULL DEFAULT (strftime('%Y-%m-%dT%H:%M:%SZ', 'now'))
);
CREATE INDEX changes_by_target ON changes (target_type, target_id, seq);
CREATE INDEX changes_by_time ON changes (created_at);

-- First row, so there is always a row for a starting cursor to point at.
INSERT INTO changes (target_type, target_id, entry_id, kind, token)
VALUES ('server', '', '', 'start', lower(hex(randomblob(8))));

-- Spaces each user's feed last reported, to notice spaces added or removed
-- (grants, groups, deletes, restores) without hooking every place that
-- changes access.
CREATE TABLE change_feed_spaces (
    user_id  TEXT NOT NULL,
    space_id TEXT NOT NULL,
    PRIMARY KEY (user_id, space_id)
);

CREATE TRIGGER change_feed_spaces_user_deleted AFTER DELETE ON users
BEGIN
    DELETE FROM change_feed_spaces WHERE user_id = OLD.id;
END;
