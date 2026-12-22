//! Etags and content fingerprints for files and folders (#99).
//!
//! **Etag.** Every API entry with an `id` gets an `etag`, a hash of its ID,
//! parent ID, name and on-disk metadata (size, modification time in
//! nanoseconds, inode), plus a revision counter for folders. Writes replace
//! files with a temp file and a rename, so a new inode and modification time
//! change the etag on every write, also for changes made outside IronDrive.
//! Renaming or moving an entry changes its etag; renaming a folder above it
//! doesn't (the parent ID stays the same).
//!
//! **Folder revisions.** A folder's own metadata only changes when its direct
//! children do, so every change through IronDrive also bumps the revision of
//! each folder above it, up to the root (`changed`). A folder's etag
//! therefore changes when anything inside it changes. Changes made directly
//! on disk deep inside a folder are only seen by the folders they touch.
//!
//! **Content hash.** The plaintext SHA-256 of a file is recorded when it is
//! written (`written`), together with the file's metadata stamp. It is only
//! reported while the stamp still matches, so a file changed in any other way
//! shows no hash rather than a stale one. `hash_now` computes it on request.

use std::path::Path;
use std::time::UNIX_EPOCH;

use rocket::futures::StreamExt;
use sha2::{Digest, Sha256};

use crate::config::AppConfig;
use crate::db::DbPool;
use crate::errors::AppError;
use crate::services::entry_ids::{self, normalize, parent_of};
use crate::services::fs_service::{self, FsEntry, TargetKind};
use crate::services::unlock_state::UnlockState;
use crate::services::{changes, crypto_service};

/// `size:mtime_ns:inode` of a file or folder on disk.
pub fn stamp_of(meta: &std::fs::Metadata) -> String {
    let mtime = meta
        .modified()
        .ok()
        .and_then(|t| t.duration_since(UNIX_EPOCH).ok())
        .map_or(0, |d| d.as_nanos());
    format!("{}:{mtime}:{}", meta.len(), inode(meta))
}

#[cfg(unix)]
fn inode(meta: &std::fs::Metadata) -> u64 {
    use std::os::unix::fs::MetadataExt;
    meta.ino()
}

#[cfg(not(unix))]
fn inode(_meta: &std::fs::Metadata) -> u64 {
    0
}

async fn stamp_at(path: &Path) -> Option<String> {
    tokio::fs::symlink_metadata(path)
        .await
        .ok()
        .map(|m| stamp_of(&m))
}

/// The etag value: 32 hex characters.
pub fn etag(
    id: &str,
    parent_id: &str,
    name: &str,
    is_dir: bool,
    stamp: &str,
    revision: i64,
) -> String {
    let mut h = Sha256::new();
    let revision = revision.to_string();
    let kind = if is_dir { "d" } else { "f" };
    for part in [
        "irondrive/etag/v1",
        id,
        parent_id,
        name,
        kind,
        stamp,
        &revision,
    ] {
        h.update(part.as_bytes());
        h.update([0u8]);
    }
    hex::encode(&h.finalize()[..16])
}

/// Stored revision, content hash and the stamp it was taken at.
struct Stored {
    revision: i64,
    content_sha256: Option<String>,
    hashed_stamp: Option<String>,
}

async fn stored(pool: &DbPool, id: &str) -> Result<Stored, AppError> {
    let row: Option<(i64, Option<String>, Option<String>)> =
        sqlx::query_as("SELECT revision, content_sha256, hashed_stamp FROM entry_ids WHERE id = ?")
            .bind(id)
            .fetch_optional(pool)
            .await?;
    Ok(match row {
        Some((revision, content_sha256, hashed_stamp)) => Stored {
            revision,
            content_sha256,
            hashed_stamp,
        },
        None => Stored {
            revision: 0,
            content_sha256: None,
            hashed_stamp: None,
        },
    })
}

async fn root_revision(pool: &DbPool, kind: TargetKind, target_id: &str) -> Result<i64, AppError> {
    let rev: Option<i64> = sqlx::query_scalar(
        "SELECT revision FROM root_revisions WHERE target_type = ? AND target_id = ?",
    )
    .bind(kind.as_str())
    .bind(target_id)
    .fetch_optional(pool)
    .await?;
    Ok(rev.unwrap_or(0))
}

/// Fill in `id`, `parent_id`, `etag` and `content_sha256` on API entries.
pub async fn describe(
    pool: &DbPool,
    config: &AppConfig,
    kind: TargetKind,
    target_id: &str,
    entries: &mut [FsEntry],
) -> Result<(), AppError> {
    entry_ids::attach(pool, kind, target_id, entries).await?;
    let root = fs_service::root_of(config, kind, target_id);
    for entry in entries.iter_mut() {
        let Some(id) = entry.id.clone() else {
            continue;
        };
        let path = normalize(&entry.path);
        let Some(stamp) = stamp_at(&root.join(&path)).await else {
            continue;
        };
        let stored = if path.is_empty() {
            Stored {
                revision: root_revision(pool, kind, target_id).await?,
                content_sha256: None,
                hashed_stamp: None,
            }
        } else {
            stored(pool, &id).await?
        };
        // The root's name is the folder's name on disk; it never changes and
        // isn't shown, so leave it out (as `current` does).
        let name = if path.is_empty() { "" } else { &entry.name };
        entry.etag = Some(etag(
            &id,
            entry.parent_id.as_deref().unwrap_or(""),
            name,
            entry.is_dir,
            &stamp,
            stored.revision,
        ));
        if !entry.is_dir && stored.hashed_stamp.as_deref() == Some(stamp.as_str()) {
            entry.content_sha256 = stored.content_sha256;
        }
    }
    Ok(())
}

/// ID and etag of whatever is at `path` now, or `None` if nothing is. Gives
/// the same etag as [`describe`].
pub async fn current(
    pool: &DbPool,
    config: &AppConfig,
    kind: TargetKind,
    target_id: &str,
    path: &str,
) -> Result<Option<(String, String)>, AppError> {
    let path = normalize(path);
    let root = fs_service::root_of(config, kind, target_id);
    // A path that isn't valid has nothing at it; the write reports why.
    let Ok(disk) = fs_service::safe_join_async(root, path.clone()).await else {
        return Ok(None);
    };
    let Ok(meta) = tokio::fs::symlink_metadata(&disk).await else {
        return Ok(None);
    };
    let is_dir = meta.is_dir();
    let id = entry_ids::ensure(pool, kind, target_id, &path, is_dir).await?;
    let (parent_id, name, revision) = if path.is_empty() {
        (
            String::new(),
            "",
            root_revision(pool, kind, target_id).await?,
        )
    } else {
        let parent = entry_ids::ensure(pool, kind, target_id, parent_of(&path), true).await?;
        let name = path.rsplit_once('/').map_or(path.as_str(), |(_, n)| n);
        (parent, name, stored(pool, &id).await?.revision)
    };
    let tag = etag(&id, &parent_id, name, is_dir, &stamp_of(&meta), revision);
    Ok(Some((id, tag)))
}

/// Something at `path` was created, changed, moved away or deleted: bump the
/// revision of every folder above it, up to the root.
pub(crate) async fn bump_ancestors(
    conn: &mut sqlx::SqliteConnection,
    kind: TargetKind,
    target_id: &str,
    path: &str,
) -> Result<(), AppError> {
    let path = normalize(path);
    let mut dir = parent_of(&path);
    while !dir.is_empty() {
        sqlx::query(
            "UPDATE entry_ids SET revision = revision + 1
             WHERE target_type = ? AND target_id = ? AND path = ?",
        )
        .bind(kind.as_str())
        .bind(target_id)
        .bind(dir)
        .execute(&mut *conn)
        .await?;
        dir = parent_of(dir);
    }
    sqlx::query(
        "INSERT INTO root_revisions (target_type, target_id, revision) VALUES (?, ?, 1)
         ON CONFLICT (target_type, target_id) DO UPDATE SET revision = revision + 1",
    )
    .bind(kind.as_str())
    .bind(target_id)
    .execute(&mut *conn)
    .await?;
    Ok(())
}

/// [`bump_ancestors`] and a change-feed row for writes that don't go
/// through `entry_ids` (writing a file, creating a folder, restoring from
/// the trash). `is_dir` is what is at `path` now. The change has already
/// happened, so a failure is logged, not returned.
pub async fn changed(pool: &DbPool, kind: TargetKind, target_id: &str, path: &str, is_dir: bool) {
    let result = async {
        let mut tx = pool.begin().await?;
        bump_ancestors(&mut tx, kind, target_id, path).await?;
        changes::touched(&mut tx, kind, target_id, path, is_dir).await?;
        tx.commit().await?;
        Ok::<_, AppError>(())
    }
    .await;
    match result {
        Ok(()) => changes::wake(),
        Err(e) => {
            tracing::warn!(target_id, path, error = %e, "Could not record a change to an entry")
        }
    }
}

/// A file was written at `path` with plaintext SHA-256 `sha256` (hex, may
/// be empty if unknown): record the hash against the file as it is now, and
/// bump the folders above it. Failures are logged; the write has happened.
pub async fn written(
    pool: &DbPool,
    config: &AppConfig,
    kind: TargetKind,
    target_id: &str,
    path: &str,
    sha256: &str,
) {
    let path = normalize(path);
    let result = async {
        let id = entry_ids::ensure(pool, kind, target_id, &path, false).await?;
        let disk = fs_service::root_of(config, kind, target_id).join(&path);
        let stamp = stamp_at(&disk).await;
        let hash = (!sha256.is_empty() && stamp.is_some()).then_some(sha256);
        sqlx::query("UPDATE entry_ids SET content_sha256 = ?, hashed_stamp = ? WHERE id = ?")
            .bind(hash)
            .bind(hash.and(stamp))
            .bind(&id)
            .execute(pool)
            .await?;
        Ok::<_, AppError>(())
    }
    .await;
    if let Err(e) = result {
        tracing::warn!(target_id, path = %path, error = %e, "Could not record the file's fingerprint");
    }
    changed(pool, kind, target_id, &path, false).await;
}

/// Compute the plaintext SHA-256 of the file `entry` (decrypting it once),
/// record it, and put it on the entry. Leaves the entry alone if the file
/// changed while it was read.
pub async fn hash_now(
    pool: &DbPool,
    config: &AppConfig,
    unlock: &UnlockState,
    kind: TargetKind,
    target_id: &str,
    entry: &mut FsEntry,
) -> Result<(), AppError> {
    let (Some(id), false) = (entry.id.clone(), entry.is_dir) else {
        return Ok(());
    };
    if entry.content_sha256.is_some() {
        return Ok(());
    }
    let path = normalize(&entry.path);
    let file = fs_service::resolve_readable_file(config, unlock, kind, target_id, &path).await?;
    let before = stamp_at(&file.path).await;
    let mut stream =
        crypto_service::open_plaintext_stream(&file.data_key, &file.path, 0, u64::MAX).await?;
    let mut hasher = Sha256::new();
    while let Some(chunk) = stream.next().await {
        let chunk = chunk.map_err(|e| AppError::Internal(format!("Failed to read file: {e}")))?;
        hasher.update(&chunk);
    }
    let after = stamp_at(&file.path).await;
    if before.is_none() || before != after {
        return Ok(());
    }
    let hash = hex::encode(hasher.finalize());
    sqlx::query("UPDATE entry_ids SET content_sha256 = ?, hashed_stamp = ? WHERE id = ?")
        .bind(&hash)
        .bind(&after)
        .bind(&id)
        .execute(pool)
        .await?;
    entry.content_sha256 = Some(hash);
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::etag;

    #[test]
    fn etag_changes_with_each_part() {
        let base = etag("id", "parent", "a.txt", false, "1:2:3", 0);
        assert_eq!(base.len(), 32);
        assert_eq!(base, etag("id", "parent", "a.txt", false, "1:2:3", 0));
        for other in [
            etag("id2", "parent", "a.txt", false, "1:2:3", 0),
            etag("id", "parent2", "a.txt", false, "1:2:3", 0),
            etag("id", "parent", "b.txt", false, "1:2:3", 0),
            etag("id", "parent", "a.txt", true, "1:2:3", 0),
            etag("id", "parent", "a.txt", false, "1:2:4", 0),
            etag("id", "parent", "a.txt", false, "1:2:3", 1),
        ] {
            assert_ne!(base, other);
        }
        // Parts are separated, so shifting text between them changes it too.
        assert_ne!(
            etag("ab", "c", "n", false, "s", 0),
            etag("a", "bc", "n", false, "s", 0)
        );
    }
}
