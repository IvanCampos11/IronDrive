//! Permanent IDs for files and folders.
//!
//! Entries are stored on disk and addressed by path. This module keeps a
//! path → ID table (`entry_ids`) so the API can return an ID that stays the
//! same when an entry is renamed or moved. IDs are handed out lazily the
//! first time an entry is listed or looked up, and follow the entry through
//! `moved`. A deleted entry's ID is dropped with `forget`; an entry moved to
//! the trash keeps its IDs with the trash item (`trashed`, `trash_ids`).
//!
//! The root of a library or space has no row: its ID is the library or
//! space ID itself, and it is the `parent_id` of every top-level entry.

use std::collections::HashMap;

use uuid::Uuid;

use crate::db::DbPool;
use crate::errors::AppError;
use crate::services::fs_service::{FsEntry, TargetKind};
use crate::services::{changes, fingerprints, trash_ids};

/// Normalize a user path the way listings report it: `/`-separated, with no
/// leading or trailing slash.
pub fn normalize(path: &str) -> String {
    path.replace('\\', "/").trim_matches('/').to_string()
}

/// Parent folder of a normalized path (`""` for top-level entries).
pub fn parent_of(path: &str) -> &str {
    path.rsplit_once('/').map_or("", |(parent, _)| parent)
}

/// ID of the entry at `path`, creating one if it has none yet. An empty path
/// is the root, whose ID is `target_id`.
pub async fn ensure(
    pool: &DbPool,
    kind: TargetKind,
    target_id: &str,
    path: &str,
    is_dir: bool,
) -> Result<String, AppError> {
    let path = normalize(path);
    if path.is_empty() {
        return Ok(target_id.to_string());
    }
    let map = ensure_many(pool, kind, target_id, &[(path.clone(), is_dir)]).await?;
    map.get(&path)
        .cloned()
        .ok_or_else(|| AppError::Internal("Entry ID missing after insert".into()))
}

/// `(id, parent_id)` of the entry just written at `path`, for API responses.
/// The write has already happened, so a failure here is logged and gives
/// `(None, None)` instead of failing the request.
pub async fn after_write(
    pool: &DbPool,
    kind: TargetKind,
    target_id: &str,
    path: &str,
    is_dir: bool,
) -> (Option<String>, Option<String>) {
    let path = normalize(path);
    let ids = async {
        let id = ensure(pool, kind, target_id, &path, is_dir).await?;
        let parent = ensure(pool, kind, target_id, parent_of(&path), true).await?;
        Ok::<_, AppError>((id, parent))
    };
    match ids.await {
        Ok((id, parent)) => (Some(id), Some(parent)),
        Err(e) => {
            tracing::warn!(target_id, path = %path, error = %e, "Could not look up entry ID after a write");
            (None, None)
        }
    }
}

/// ID already recorded for `path`, whatever its type, without creating one.
/// Used after a rename, where the entry kept its ID. Errors are logged and
/// give `None` (the rename itself has happened).
pub async fn recorded(
    pool: &DbPool,
    kind: TargetKind,
    target_id: &str,
    path: &str,
) -> Option<String> {
    let path = normalize(path);
    if path.is_empty() {
        return Some(target_id.to_string());
    }
    sqlx::query_scalar(
        "SELECT id FROM entry_ids WHERE target_type = ? AND target_id = ? AND path = ?",
    )
    .bind(kind.as_str())
    .bind(target_id)
    .bind(&path)
    .fetch_optional(pool)
    .await
    .unwrap_or_else(|e| {
        tracing::warn!(target_id, path = %path, error = %e, "Could not look up entry ID");
        None
    })
}

/// IDs for several `(path, is_dir)` entries at once, in one transaction.
/// A row whose type no longer matches (a file replaced by a folder of the
/// same name, or the reverse) gets a fresh ID.
pub async fn ensure_many(
    pool: &DbPool,
    kind: TargetKind,
    target_id: &str,
    entries: &[(String, bool)],
) -> Result<HashMap<String, String>, AppError> {
    let mut out = HashMap::with_capacity(entries.len());
    if entries.is_empty() {
        return Ok(out);
    }
    let mut tx = pool.begin().await?;
    for (path, is_dir) in entries {
        let (id, _) = ensure_in(&mut tx, kind, target_id, path, *is_dir).await?;
        out.insert(path.clone(), id);
    }
    tx.commit().await?;
    Ok(out)
}

/// ID of the entry at the normalized, non-empty `path` on an open
/// connection, and whether it was just created.
pub(crate) async fn ensure_in(
    conn: &mut sqlx::SqliteConnection,
    kind: TargetKind,
    target_id: &str,
    path: &str,
    is_dir: bool,
) -> Result<(String, bool), AppError> {
    let existing: Option<(String, bool)> = sqlx::query_as(
        "SELECT id, is_dir FROM entry_ids WHERE target_type = ? AND target_id = ? AND path = ?",
    )
    .bind(kind.as_str())
    .bind(target_id)
    .bind(path)
    .fetch_optional(&mut *conn)
    .await?;
    match existing {
        Some((id, was_dir)) if was_dir == is_dir => return Ok((id, false)),
        Some(_) => {
            sqlx::query(
                "DELETE FROM entry_ids WHERE target_type = ? AND target_id = ? AND path = ?",
            )
            .bind(kind.as_str())
            .bind(target_id)
            .bind(path)
            .execute(&mut *conn)
            .await?;
        }
        None => {}
    }
    let id = Uuid::new_v4().to_string();
    sqlx::query(
        "INSERT INTO entry_ids (id, target_type, target_id, path, is_dir)
         VALUES (?, ?, ?, ?, ?)",
    )
    .bind(&id)
    .bind(kind.as_str())
    .bind(target_id)
    .bind(path)
    .bind(is_dir)
    .execute(&mut *conn)
    .await?;
    Ok((id, true))
}

/// Fill in `id` and `parent_id` on API entries. `dir` is the folder the
/// entries were listed from (`""` for the root); for a single-entry lookup
/// pass the entry's own parent.
pub async fn attach(
    pool: &DbPool,
    kind: TargetKind,
    target_id: &str,
    entries: &mut [FsEntry],
) -> Result<(), AppError> {
    let wanted: Vec<(String, bool)> = entries
        .iter()
        .filter(|e| !normalize(&e.path).is_empty())
        .map(|e| (normalize(&e.path), e.is_dir))
        .collect();
    let mut ids = ensure_many(pool, kind, target_id, &wanted).await?;

    // Parents are almost always the same folder; look each distinct one up once.
    let mut parent_ids: HashMap<String, String> = HashMap::new();
    for entry in entries.iter_mut() {
        let path = normalize(&entry.path);
        if path.is_empty() {
            entry.id = Some(target_id.to_string());
            entry.parent_id = None;
            continue;
        }
        entry.id = ids.remove(&path);
        let parent = parent_of(&path).to_string();
        if !parent_ids.contains_key(&parent) {
            let id = ensure(pool, kind, target_id, &parent, true).await?;
            parent_ids.insert(parent.clone(), id);
        }
        entry.parent_id = parent_ids.get(&parent).cloned();
    }
    Ok(())
}

/// Range of paths below `dir`: `dir/…` sorts between `dir/` and `dir0`
/// (`0` is the character after `/`), so no LIKE escaping is needed.
pub(crate) fn below(dir: &str) -> (String, String) {
    (format!("{dir}/"), format!("{dir}0"))
}

/// An entry (and everything below it) was renamed or moved: keep its IDs.
/// `is_dir` is what is at `new_path` now.
pub async fn moved(
    pool: &DbPool,
    kind: TargetKind,
    target_id: &str,
    old_path: &str,
    new_path: &str,
    is_dir: bool,
) -> Result<(), AppError> {
    let old = normalize(old_path);
    let new = normalize(new_path);
    if old.is_empty() || new.is_empty() || old == new {
        return Ok(());
    }
    let mut tx = pool.begin().await?;
    // Anything already recorded at the destination is stale (the rename
    // refuses to overwrite, so it can only be a leftover).
    forget_in(&mut tx, kind, target_id, &new).await?;

    let (lo, hi) = below(&old);
    sqlx::query(
        "UPDATE entry_ids SET path = ? || substr(path, ?)
         WHERE target_type = ? AND target_id = ? AND path >= ? AND path < ?",
    )
    .bind(&new)
    .bind(old.chars().count() as i64 + 1)
    .bind(kind.as_str())
    .bind(target_id)
    .bind(&lo)
    .bind(&hi)
    .execute(&mut *tx)
    .await?;
    sqlx::query(
        "UPDATE entry_ids SET path = ? WHERE target_type = ? AND target_id = ? AND path = ?",
    )
    .bind(&new)
    .bind(kind.as_str())
    .bind(target_id)
    .bind(&old)
    .execute(&mut *tx)
    .await?;
    // Both the old and the new folder changed.
    fingerprints::bump_ancestors(&mut tx, kind, target_id, &old).await?;
    fingerprints::bump_ancestors(&mut tx, kind, target_id, &new).await?;
    changes::touched(&mut tx, kind, target_id, &new, is_dir).await?;
    tx.commit().await?;
    changes::wake();
    Ok(())
}

/// Path and type of the entry with this ID, as `(path, is_dir)`. The ID of
/// the library or space itself resolves to the root (`""`). IDs that belong
/// to another library or space, or that no longer exist, are `NotFound`.
pub async fn resolve(
    pool: &DbPool,
    kind: TargetKind,
    target_id: &str,
    id: &str,
) -> Result<(String, bool), AppError> {
    if id == target_id {
        return Ok((String::new(), true));
    }
    let row: Option<(String, bool)> = sqlx::query_as(
        "SELECT path, is_dir FROM entry_ids WHERE id = ? AND target_type = ? AND target_id = ?",
    )
    .bind(id)
    .bind(kind.as_str())
    .bind(target_id)
    .fetch_optional(pool)
    .await?;
    row.ok_or(AppError::NotFound)
}

/// An entry (and everything below it) was deleted.
pub async fn forget(
    pool: &DbPool,
    kind: TargetKind,
    target_id: &str,
    path: &str,
) -> Result<(), AppError> {
    forget_with(pool, kind, target_id, path, None).await
}

/// An entry (and everything below it) was moved to the trash as
/// `trash_id`. Same as [`forget`] for the live table and the feed, but the
/// IDs are kept with the trash item so a restore brings them back.
pub async fn trashed(
    pool: &DbPool,
    kind: TargetKind,
    target_id: &str,
    path: &str,
    trash_id: &str,
) -> Result<(), AppError> {
    forget_with(pool, kind, target_id, path, Some(trash_id)).await
}

async fn forget_with(
    pool: &DbPool,
    kind: TargetKind,
    target_id: &str,
    path: &str,
    trash_id: Option<&str>,
) -> Result<(), AppError> {
    let path = normalize(path);
    if path.is_empty() {
        return Ok(());
    }
    let mut tx = pool.begin().await?;
    if let Some(trash_id) = trash_id {
        trash_ids::park(&mut tx, kind, target_id, &path, trash_id).await?;
    }
    let id: Option<String> = sqlx::query_scalar(
        "SELECT id FROM entry_ids WHERE target_type = ? AND target_id = ? AND path = ?",
    )
    .bind(kind.as_str())
    .bind(target_id)
    .bind(&path)
    .fetch_optional(&mut *tx)
    .await?;
    forget_in(&mut tx, kind, target_id, &path).await?;
    fingerprints::bump_ancestors(&mut tx, kind, target_id, &path).await?;
    // An entry without an ID was never seen through the API, so no client
    // needs to hear about it. Entries below a folder go with it.
    if let Some(id) = id {
        changes::record(&mut tx, kind, target_id, &id, changes::DELETED).await?;
    }
    tx.commit().await?;
    changes::wake();
    Ok(())
}

pub(crate) async fn forget_in(
    conn: &mut sqlx::SqliteConnection,
    kind: TargetKind,
    target_id: &str,
    path: &str,
) -> Result<(), AppError> {
    let (lo, hi) = below(path);
    sqlx::query(
        "DELETE FROM entry_ids WHERE target_type = ? AND target_id = ?
         AND (path = ? OR (path >= ? AND path < ?))",
    )
    .bind(kind.as_str())
    .bind(target_id)
    .bind(path)
    .bind(&lo)
    .bind(&hi)
    .execute(&mut *conn)
    .await?;
    Ok(())
}

/// Drop every ID of a space that is being deleted.
pub async fn forget_space(
    conn: &mut sqlx::SqliteConnection,
    space_id: &str,
) -> Result<(), AppError> {
    sqlx::query("DELETE FROM entry_ids WHERE target_type = 'space' AND target_id = ?")
        .bind(space_id)
        .execute(&mut *conn)
        .await?;
    sqlx::query("DELETE FROM root_revisions WHERE target_type = 'space' AND target_id = ?")
        .bind(space_id)
        .execute(&mut *conn)
        .await?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn normalizes_paths() {
        assert_eq!(normalize("/a/b/"), "a/b");
        assert_eq!(normalize("a\\b"), "a/b");
        assert_eq!(normalize(""), "");
    }

    #[test]
    fn finds_parent() {
        assert_eq!(parent_of("a/b/c"), "a/b");
        assert_eq!(parent_of("a"), "");
    }
}
