//! Change log behind the change feed for sync clients (#98).
//!
//! Every change through IronDrive adds a row to `changes` naming the entry by
//! ID: uploads, new folders, renames and moves (`touched`), deletes and
//! moves to the trash (`record` with [`DELETED`]). The feed
//! (`change_feed`) reads the rows after a cursor and reports each entry once,
//! as it is now, so the log never needs to describe what happened.
//!
//! Entries that have never had an ID were never seen through the API, so no
//! client knows them. A new entry gets an ID when it is recorded, and so do
//! the folders above it that had none yet (folders created along the way),
//! so a client can place it.
//!
//! **Cursors** are `c1.<seq>.<token>`: the last row a client has seen and
//! that row's random token. A cursor is only accepted while its row still
//! exists with the same token. Rows older than [`RETENTION_DAYS`] are pruned
//! (the newest row always stays), and a database restored from a backup has
//! different rows, so in both cases the client is told to start over with a
//! full listing instead of missing changes.

use std::sync::OnceLock;

use tokio::sync::Notify;

use crate::db::DbPool;
use crate::errors::AppError;
use crate::services::entry_ids::{self, normalize, parent_of};
use crate::services::fs_service::TargetKind;

/// The entry was created or changed, or moved here.
pub const CHANGED: &str = "changed";
/// The entry (and anything below it) is gone.
pub const DELETED: &str = "deleted";
pub const SPACE_ADDED: &str = "space_added";
pub const SPACE_REMOVED: &str = "space_removed";
/// Key material changed: an E2EE account's keys and slots (`e2ee_account`)
/// or a library's root keys (`e2ee_library`, no entry). Clients refresh
/// their key cache.
pub const KEYS: &str = "keys";

/// Rows older than this are pruned. A client away for longer does a full
/// listing.
pub const RETENTION_DAYS: i64 = 30;

/// Wakes long-polling feed requests after a change is committed.
fn notifier() -> &'static Notify {
    static NOTIFY: OnceLock<Notify> = OnceLock::new();
    NOTIFY.get_or_init(Notify::new)
}

/// Call after committing a change, so waiting feed requests look again.
pub fn wake() {
    notifier().notify_waiters();
}

/// A future that completes on the next [`wake`]. Create (and `enable`) it
/// before reading the log, so a change committed in between isn't missed.
pub fn next_change() -> tokio::sync::futures::Notified<'static> {
    notifier().notified()
}

fn token() -> String {
    hex::encode(crate::utils::rng::random_array::<8>())
}

/// Add a row for `entry_id` in a library or space.
pub(crate) async fn record(
    conn: &mut sqlx::SqliteConnection,
    kind: TargetKind,
    target_id: &str,
    entry_id: &str,
    what: &str,
) -> Result<(), AppError> {
    insert(conn, kind.as_str(), target_id, entry_id, what).await
}

/// Add a row for an E2EE target (`e2ee_library`, `e2ee_account`), which
/// has no [`TargetKind`].
pub(crate) async fn record_target(
    conn: &mut sqlx::SqliteConnection,
    target_type: &str,
    target_id: &str,
    entry_id: &str,
    what: &str,
) -> Result<(), AppError> {
    insert(conn, target_type, target_id, entry_id, what).await
}

async fn insert(
    conn: &mut sqlx::SqliteConnection,
    target_type: &str,
    target_id: &str,
    entry_id: &str,
    what: &str,
) -> Result<(), AppError> {
    sqlx::query(
        "INSERT INTO changes (target_type, target_id, entry_id, kind, token)
         VALUES (?, ?, ?, ?, ?)",
    )
    .bind(target_type)
    .bind(target_id)
    .bind(entry_id)
    .bind(what)
    .bind(token())
    .execute(&mut *conn)
    .await?;
    Ok(())
}

/// The entry at `path` (a file if `!is_dir`) was created, written or moved
/// there. Gives it an ID if it has none, and also any folder above it that
/// has none yet, recording each so clients learn about them in order.
pub(crate) async fn touched(
    conn: &mut sqlx::SqliteConnection,
    kind: TargetKind,
    target_id: &str,
    path: &str,
    is_dir: bool,
) -> Result<(), AppError> {
    let path = normalize(path);
    if path.is_empty() {
        return Ok(());
    }
    // Folders above without an ID, from the closest one up.
    let mut new_dirs = Vec::new();
    let mut dir = parent_of(&path);
    while !dir.is_empty() {
        let known: Option<i64> = sqlx::query_scalar(
            "SELECT 1 FROM entry_ids WHERE target_type = ? AND target_id = ? AND path = ?",
        )
        .bind(kind.as_str())
        .bind(target_id)
        .bind(dir)
        .fetch_optional(&mut *conn)
        .await?;
        if known.is_some() {
            break;
        }
        new_dirs.push(dir.to_string());
        dir = parent_of(dir);
    }
    for dir in new_dirs.iter().rev() {
        let (id, _) = entry_ids::ensure_in(conn, kind, target_id, dir, true).await?;
        record(conn, kind, target_id, &id, CHANGED).await?;
    }
    let (id, _) = entry_ids::ensure_in(conn, kind, target_id, &path, is_dir).await?;
    record(conn, kind, target_id, &id, CHANGED).await
}

/// Where a feed read starts or stops: a row in `changes`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Cursor {
    pub seq: i64,
    pub token: String,
}

impl Cursor {
    pub fn encode(&self) -> String {
        format!("c1.{}.{}", self.seq, self.token)
    }

    /// Parse a cursor string. Anything malformed is a bad request; a
    /// well-formed cursor that no longer matches is checked by [`check`].
    pub fn parse(s: &str) -> Result<Self, AppError> {
        let bad = || AppError::BadRequest("Invalid cursor.".into());
        let mut parts = s.split('.');
        if parts.next() != Some("c1") {
            return Err(bad());
        }
        let seq = parts
            .next()
            .and_then(|p| p.parse::<i64>().ok())
            .ok_or_else(bad)?;
        let token = parts.next().filter(|t| !t.is_empty()).ok_or_else(bad)?;
        if parts.next().is_some() || !token.bytes().all(|b| b.is_ascii_hexdigit()) {
            return Err(bad());
        }
        Ok(Self {
            seq,
            token: token.to_string(),
        })
    }
}

/// The newest row: where a client that has just listed everything starts.
pub async fn head(pool: &DbPool) -> Result<Cursor, AppError> {
    let (seq, token): (i64, String) =
        sqlx::query_as("SELECT seq, token FROM changes ORDER BY seq DESC LIMIT 1")
            .fetch_one(pool)
            .await?;
    Ok(Cursor { seq, token })
}

/// `CursorExpired` unless the cursor's row is still there with its token.
pub async fn check(pool: &DbPool, cursor: &Cursor) -> Result<(), AppError> {
    let found: Option<i64> =
        sqlx::query_scalar("SELECT 1 FROM changes WHERE seq = ? AND token = ?")
            .bind(cursor.seq)
            .bind(&cursor.token)
            .fetch_optional(pool)
            .await?;
    found.map(|_| ()).ok_or(AppError::CursorExpired)
}

/// One row of the log, the newest for its entry within a read.
#[derive(Debug, Clone, sqlx::FromRow)]
pub struct Row {
    pub seq: i64,
    pub token: String,
    pub target_type: String,
    pub target_id: String,
    pub entry_id: String,
    pub kind: String,
}

/// The newest row of each entry changed after `after` and up to `upto`,
/// in the user's library, the given spaces, or about their spaces, oldest
/// first. At most `limit` rows.
/// `e2ee_library_id` adds the user's end-to-end encrypted library; the
/// `keys` rows of their E2EE account are always included.
#[allow(clippy::too_many_arguments)]
pub async fn rows(
    pool: &DbPool,
    user_id: &str,
    library_id: &str,
    space_ids: &[String],
    e2ee_library_id: Option<&str>,
    after: i64,
    upto: i64,
    limit: i64,
) -> Result<Vec<Row>, AppError> {
    let spaces = serde_json::to_string(space_ids)
        .map_err(|e| AppError::Internal(format!("Failed to encode space list: {e}")))?;
    let rows = sqlx::query_as::<_, Row>(
        "SELECT seq, token, target_type, target_id, entry_id, kind FROM changes
         WHERE seq IN (
             SELECT MAX(seq) FROM changes
             WHERE seq > ?1 AND seq <= ?2 AND (
                 (target_type = 'library' AND target_id = ?3)
                 OR (target_type = 'user' AND target_id = ?4)
                 OR (target_type = 'space' AND target_id IN (SELECT value FROM json_each(?5)))
                 OR (target_type = 'e2ee_library' AND target_id = ?7)
                 OR (target_type = 'e2ee_account' AND target_id = ?4)
             )
             GROUP BY target_type, target_id, entry_id
         )
         ORDER BY seq
         LIMIT ?6",
    )
    .bind(after)
    .bind(upto)
    .bind(library_id)
    .bind(user_id)
    .bind(spaces)
    .bind(limit)
    .bind(e2ee_library_id.unwrap_or(""))
    .fetch_all(pool)
    .await?;
    Ok(rows)
}

/// Compare the spaces `user_id` can see now with the ones their feed last
/// reported, and record the difference as `space_added` / `space_removed`.
///
/// Each space is its own small transaction that starts with the write, so
/// two feed requests at once record each difference only once.
pub async fn sync_spaces(pool: &DbPool, user_id: &str, visible: &[String]) -> Result<(), AppError> {
    let known: Vec<String> =
        sqlx::query_scalar("SELECT space_id FROM change_feed_spaces WHERE user_id = ?")
            .bind(user_id)
            .fetch_all(pool)
            .await?;
    let mut any = false;
    for space in visible.iter().filter(|s| !known.contains(s)) {
        let mut tx = pool.begin().await?;
        let added = sqlx::query(
            "INSERT OR IGNORE INTO change_feed_spaces (user_id, space_id) VALUES (?, ?)",
        )
        .bind(user_id)
        .bind(space)
        .execute(&mut *tx)
        .await?;
        if added.rows_affected() == 1 {
            insert(&mut tx, "user", user_id, space, SPACE_ADDED).await?;
            any = true;
        }
        tx.commit().await?;
    }
    for space in known.iter().filter(|s| !visible.contains(s)) {
        let mut tx = pool.begin().await?;
        let removed =
            sqlx::query("DELETE FROM change_feed_spaces WHERE user_id = ? AND space_id = ?")
                .bind(user_id)
                .bind(space)
                .execute(&mut *tx)
                .await?;
        if removed.rows_affected() == 1 {
            insert(&mut tx, "user", user_id, space, SPACE_REMOVED).await?;
            any = true;
        }
        tx.commit().await?;
    }
    if any {
        wake();
    }
    Ok(())
}

/// Drop rows older than [`RETENTION_DAYS`], always keeping the newest row.
/// Returns how many were removed.
pub async fn prune(pool: &DbPool, retention_days: i64) -> Result<u64, AppError> {
    let cutoff = (chrono::Utc::now() - chrono::Duration::days(retention_days))
        .format("%Y-%m-%dT%H:%M:%SZ")
        .to_string();
    let done = sqlx::query(
        "DELETE FROM changes WHERE created_at < ?
         AND seq < (SELECT MAX(seq) FROM changes)",
    )
    .bind(cutoff)
    .execute(pool)
    .await?;
    Ok(done.rows_affected())
}

#[cfg(test)]
mod tests {
    use super::Cursor;

    #[test]
    fn cursors_round_trip() {
        let c = Cursor {
            seq: 42,
            token: "00ff12ab00ff12ab".into(),
        };
        assert_eq!(Cursor::parse(&c.encode()).unwrap(), c);
    }

    #[test]
    fn bad_cursors_are_refused() {
        for bad in [
            "",
            "c1",
            "c1.1",
            "c1.x.ab",
            "c2.1.ab",
            "c1.1.",
            "c1.1.zz",
            "c1.1.ab.cd",
        ] {
            assert!(Cursor::parse(bad).is_err(), "{bad:?}");
        }
    }
}
