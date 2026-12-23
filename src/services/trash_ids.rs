//! Entry IDs of trashed items, so a restore brings the same IDs back.
//!
//! Moving an entry to the trash takes its `entry_ids` rows, and those of
//! everything below it, out of the live table (the feed reports it deleted)
//! and keeps them in `trash_entry_ids` under the trash item. Restoring puts
//! them back at the restored path, so sync clients see the entry come back
//! instead of a delete plus a new entry. Revisions and recorded hashes come
//! back too: moving in and out of the trash is a rename, so the files on
//! disk are unchanged.
//!
//! An ID is only replaced when it can't be reused because something else
//! has it now. The rows go with the trash item when it is deleted for good
//! (`ON DELETE CASCADE`).

use crate::db::DbPool;
use crate::errors::AppError;
use crate::services::entry_ids::{self, normalize};
use crate::services::fs_service::TargetKind;
use crate::services::{changes, fingerprints};

/// Keep the IDs of the entry at the normalized `path` and everything below
/// it with trash item `trash_id`. Call before the live rows are deleted, in
/// the same transaction.
pub(crate) async fn park(
    conn: &mut sqlx::SqliteConnection,
    kind: TargetKind,
    target_id: &str,
    path: &str,
    trash_id: &str,
) -> Result<(), AppError> {
    let (lo, hi) = entry_ids::below(path);
    sqlx::query(
        "INSERT INTO trash_entry_ids
             (trash_id, rel_path, id, is_dir, revision, content_sha256, hashed_stamp)
         SELECT ?, CASE WHEN path = ? THEN '' ELSE substr(path, ?) END,
                id, is_dir, revision, content_sha256, hashed_stamp
         FROM entry_ids WHERE target_type = ? AND target_id = ?
         AND (path = ? OR (path >= ? AND path < ?))",
    )
    .bind(trash_id)
    .bind(path)
    .bind(path.chars().count() as i64 + 2)
    .bind(kind.as_str())
    .bind(target_id)
    .bind(path)
    .bind(&lo)
    .bind(&hi)
    .execute(&mut *conn)
    .await?;
    Ok(())
}

/// What happened to the IDs of a restored entry.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct Unparked {
    /// The restored entry has the ID it had before it was trashed.
    pub id_kept: bool,
    /// Entries (the restored one and those inside it) that had an ID before
    /// and got a new one because the old one was taken.
    pub new_ids: u64,
}

#[derive(sqlx::FromRow)]
struct Parked {
    rel_path: String,
    id: String,
    is_dir: bool,
    revision: i64,
    content_sha256: Option<String>,
    hashed_stamp: Option<String>,
}

/// Trash item `trash_id` was restored at `restored` (`is_dir` is what is
/// there now): put its IDs back, bump the folders above, and add the
/// change-feed rows for the entry and everything inside that had an ID.
pub async fn unpark(
    pool: &DbPool,
    kind: TargetKind,
    target_id: &str,
    trash_id: &str,
    restored: &str,
    is_dir: bool,
) -> Result<Unparked, AppError> {
    let restored = normalize(restored);
    let mut tx = pool.begin().await?;
    let rows: Vec<Parked> = sqlx::query_as(
        "SELECT rel_path, id, is_dir, revision, content_sha256, hashed_stamp
         FROM trash_entry_ids WHERE trash_id = ? ORDER BY rel_path",
    )
    .bind(trash_id)
    .fetch_all(&mut *tx)
    .await?;

    // The restore picked a name nothing was using, so anything recorded at
    // or below it is a leftover.
    entry_ids::forget_in(&mut tx, kind, target_id, &restored).await?;

    let mut out = Unparked::default();
    // (path, kept ID or None, is_dir), parents before what is inside them.
    let mut back = Vec::with_capacity(rows.len());
    for row in rows {
        let path = if row.rel_path.is_empty() {
            restored.clone()
        } else {
            format!("{restored}/{}", row.rel_path)
        };
        let inserted = sqlx::query(
            "INSERT INTO entry_ids
                 (id, target_type, target_id, path, is_dir, revision, content_sha256, hashed_stamp)
             VALUES (?, ?, ?, ?, ?, ?, ?, ?)
             ON CONFLICT DO NOTHING",
        )
        .bind(&row.id)
        .bind(kind.as_str())
        .bind(target_id)
        .bind(&path)
        .bind(row.is_dir)
        .bind(row.revision)
        .bind(&row.content_sha256)
        .bind(&row.hashed_stamp)
        .execute(&mut *tx)
        .await?
        .rows_affected()
            == 1;
        if inserted {
            if path == restored {
                out.id_kept = true;
            }
        } else {
            out.new_ids += 1;
        }
        back.push((path, inserted.then_some(row.id), row.is_dir));
    }
    sqlx::query("DELETE FROM trash_entry_ids WHERE trash_id = ?")
        .bind(trash_id)
        .execute(&mut *tx)
        .await?;

    fingerprints::bump_ancestors(&mut tx, kind, target_id, &restored).await?;
    // The entry itself, plus any folder above it that had to be recreated.
    changes::touched(&mut tx, kind, target_id, &restored, is_dir).await?;
    for (path, id, entry_is_dir) in back {
        if path == restored {
            continue;
        }
        match id {
            Some(id) => changes::record(&mut tx, kind, target_id, &id, changes::CHANGED).await?,
            None => changes::touched(&mut tx, kind, target_id, &path, entry_is_dir).await?,
        }
    }
    tx.commit().await?;
    changes::wake();
    Ok(out)
}
