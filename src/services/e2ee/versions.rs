//! Versions of E2EE files: history, restoring or copying without uploading
//! again, setting conflicts aside, and reading blobs (e2ee.md §7.2, §7.3,
//! §7.6).
//!
//! A restore, "Use this one" on a conflict and "Keep both" are all a new
//! version that points at an existing blob. Its version key is wrapped
//! again under the target's file key, and the author signs a version record
//! naming the source, so readers accept the source's IDs in the header. The
//! source must be an original (not itself a copy), so the IDs in the header
//! are always the source's own. Copies take no extra quota: the blob is
//! shared, and released only when no version uses it any more.

use irondrive_crypto::format::chain::ChainKind;
use irondrive_crypto::records::VersionRecord;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use sqlx::SqliteConnection;

use super::commit::{author_key, check_keys, require_if_match, CommitContext};
use super::library::CONTAINER;
use super::tree::{self, Container, NameIn};
use super::views::{self, EntryOut, VersionOut, VersionRow};
use super::{b64, invalid, malformed, parse_id, parse_opt_id};
use crate::db::DbPool;
use crate::errors::{AppError, PreconditionDetails};
use crate::services::blobs::gc;
use crate::services::changes;

#[derive(Debug, Clone, Deserialize)]
pub struct CopyIn {
    /// The new version.
    pub version_id: String,
    /// An original version (not a copy) whose blob the new one uses.
    pub source_version_id: String,
    /// The version key, wrapped under the target's file key (kind 1).
    #[serde(with = "b64")]
    pub key_record: Vec<u8>,
    #[serde(default)]
    pub previous_version_id: Option<String>,
    #[serde(default)]
    pub device_id: Option<String>,
    #[serde(with = "b64")]
    pub author_sig: Vec<u8>,
    /// New key versions on the path, top-down.
    #[serde(default)]
    pub keys: Vec<String>,
}

/// "Keep both": a new file in a folder, using an existing version's blob.
#[derive(Debug, Clone, Deserialize)]
pub struct CopyFileIn {
    pub id: String,
    #[serde(flatten)]
    pub name: NameIn,
    /// Key version 1 of the new file's key.
    #[serde(with = "b64")]
    pub key: Vec<u8>,
    pub version: CopyIn,
}

#[derive(Debug, Clone, Serialize)]
pub struct History {
    pub entry_id: String,
    pub current_version_id: Option<String>,
    pub versions: Vec<VersionOut>,
}

pub async fn history(
    pool: &DbPool,
    container: &Container,
    entry_id: &str,
) -> Result<History, AppError> {
    let mut conn = pool.acquire().await?;
    let e = tree::entry_in(&mut conn, container, entry_id).await?;
    let current = e.current_version_id.clone();
    let versions = views::versions_of(&mut conn, entry_id)
        .await?
        .into_iter()
        .map(|v| VersionOut::new(v, current.as_deref()))
        .collect();
    Ok(History {
        entry_id: e.id,
        current_version_id: current,
        versions,
    })
}

/// A version of an entry in `container`.
pub async fn version_in(
    conn: &mut SqliteConnection,
    container: &Container,
    id: &str,
) -> Result<VersionRow, AppError> {
    let v = views::version(&mut *conn, id)
        .await?
        .ok_or(AppError::NotFound)?;
    tree::entry_in(conn, container, &v.entry_id).await?;
    Ok(v)
}

/// Check and add a copy of `req.source_version_id` as a version of
/// `entry_id` (whose parent is `parent`). `extra` holds key versions this
/// request adds (a new file's key). Returns the new version's ID.
#[allow(clippy::too_many_arguments)]
async fn add_copy(
    conn: &mut SqliteConnection,
    container: &Container,
    ctx: &CommitContext<'_>,
    entry_id: &str,
    parent: &str,
    req: &CopyIn,
    mut extra: Vec<irondrive_crypto::format::chain::ChainRecord>,
    make_current: bool,
) -> Result<String, AppError> {
    let version_id = parse_id("version_id", &req.version_id)?;
    if version_id.is_nil() {
        return Err(malformed("version_id"));
    }
    let source = version_in(conn, container, &req.source_version_id).await?;
    if source.source_version_id.is_some() {
        return Err(malformed("source_version_id"));
    }
    let record = tree::parse_record("key_record", &req.key_record)?;
    if record.kind != ChainKind::VersionKey
        || record.child_id != version_id
        || record.child_key_version != 0
        || record.parent_id.to_hyphenated() != entry_id
    {
        return Err(malformed("key_record"));
    }
    let path_keys = check_keys(conn, container, &req.keys).await?;
    extra.extend(path_keys.iter().copied());
    tree::check_current(
        conn,
        container,
        entry_id,
        parent,
        record.parent_key_version,
        &extra,
    )
    .await?;
    let previous = match &req.previous_version_id {
        Some(p) => {
            let id = parse_id("previous_version_id", p)?;
            let theirs: Option<String> =
                sqlx::query_scalar("SELECT entry_id FROM e2ee_versions WHERE id = ?")
                    .bind(id.to_hyphenated())
                    .fetch_optional(&mut *conn)
                    .await?;
            if theirs.as_deref() != Some(entry_id) {
                return Err(malformed("previous_version_id"));
            }
            Some(id)
        }
        None => None,
    };
    let device = parse_opt_id("device_id", req.device_id.as_deref())?;
    if !device.is_nil() && Some(device.to_hyphenated().as_str()) != ctx.device_id {
        return Err(malformed("device_id"));
    }
    let sha: [u8; 32] = hex::decode(&source.sha256)
        .ok()
        .and_then(|b| b.try_into().ok())
        .ok_or_else(|| AppError::Internal("Stored version hash isn't hex".into()))?;
    let (author_kv, author) = author_key(conn, ctx.user_id).await?;
    let signed = VersionRecord {
        entry_id: parse_id("entry_id", entry_id)?,
        version_id,
        previous_version_id: previous,
        ciphertext_sha256: sha,
        meta_sha256: Sha256::digest(&source.enc_meta).into(),
        device_id: device,
        source_version_id: Some(parse_id("source_version_id", &source.id)?),
    };
    author
        .verify(&signed.encode(), &req.author_sig)
        .map_err(|e| invalid("author_sig", e))?;

    for k in &path_keys {
        tree::insert_key(conn, container, k).await?;
    }
    let version_id = version_id.to_hyphenated();
    let inserted = sqlx::query(
        "INSERT INTO e2ee_versions (id, entry_id, blob_id, size, sha256, enc_meta, key_record,
             file_key_version, state, previous_version_id, source_entry_id, source_version_id,
             author_id, author_key_version, device_id, author_sig)
         VALUES (?, ?, ?, ?, ?, ?, ?, ?, 'ok', ?, ?, ?, ?, ?, ?, ?)
         ON CONFLICT DO NOTHING",
    )
    .bind(&version_id)
    .bind(entry_id)
    .bind(&source.blob_id)
    .bind(source.size)
    .bind(&source.sha256)
    .bind(&source.enc_meta)
    .bind(&req.key_record)
    .bind(i64::from(record.parent_key_version))
    .bind(previous.map(|p| p.to_hyphenated()))
    .bind(&source.entry_id)
    .bind(&source.id)
    .bind(ctx.user_id)
    .bind(author_kv)
    .bind((!device.is_nil()).then(|| device.to_hyphenated()))
    .bind(&req.author_sig)
    .execute(&mut *conn)
    .await?;
    if inserted.rows_affected() != 1 {
        return Err(AppError::Conflict(
            "This version ID is taken. Use a new one.".into(),
        ));
    }
    if make_current {
        sqlx::query("UPDATE e2ee_entries SET current_version_id = ? WHERE id = ?")
            .bind(&version_id)
            .bind(entry_id)
            .execute(&mut *conn)
            .await?;
    }
    tree::touch(conn, container, entry_id).await?;
    changes::record_target(conn, CONTAINER, &container.id, entry_id, changes::CHANGED).await?;
    Ok(version_id)
}

/// Make a copy of another version current (restore, "Use this one").
pub async fn restore(
    pool: &DbPool,
    container: &Container,
    ctx: &CommitContext<'_>,
    entry_id: &str,
    req: &CopyIn,
) -> Result<EntryOut, AppError> {
    require_if_match(ctx.precondition)?;
    let mut tx = pool.begin().await?;
    let e = tree::entry_in(&mut tx, container, entry_id).await?;
    if e.is_folder() {
        return Err(AppError::Validation("This is a folder.".into()));
    }
    if e.deleted_at.is_some() {
        return Err(tree::in_trash());
    }
    tree::check_live_folder(&mut tx, container, &e.parent_id).await?;
    if !ctx.precondition.allows(Some(e.etag().as_str())) {
        return Err(AppError::PreconditionFailed(Box::new(
            PreconditionDetails {
                current_etag: Some(e.etag()),
                current_id: Some(e.id.clone()),
                conflict_copy: None,
            },
        )));
    }
    add_copy(
        &mut tx,
        container,
        ctx,
        entry_id,
        &e.parent_id,
        req,
        Vec::new(),
        true,
    )
    .await?;
    let row = tree::entry_in(&mut tx, container, entry_id).await?;
    let out = views::entry_out(&mut tx, row).await?;
    tx.commit().await?;
    changes::wake();
    Ok(out)
}

/// "Keep both": a new file in `parent` with a copy of a version.
pub async fn copy_to_new_file(
    pool: &DbPool,
    container: &Container,
    ctx: &CommitContext<'_>,
    parent: &str,
    req: &CopyFileIn,
) -> Result<EntryOut, AppError> {
    let id = parse_id("id", &req.id)?;
    if id.is_nil() {
        return Err(malformed("id"));
    }
    let id = id.to_hyphenated();
    let key = tree::parse_record("key", &req.key)?;
    let mut tx = pool.begin().await?;
    tree::check_live_folder(&mut tx, container, parent).await?;
    req.name.check(&mut tx, container, parent).await?;
    tree::check_new_key(&mut tx, container, &key, &id, 1, parent, &[]).await?;
    if tree::entry(&mut *tx, &id).await?.is_some() {
        return Err(AppError::Conflict("This ID is taken.".into()));
    }
    if let Some(other) = tree::name_taken(&mut tx, parent, &req.name.name_mac, None).await? {
        return Err(tree::name_taken_error(&other));
    }
    sqlx::query(
        "INSERT INTO e2ee_entries (id, container_type, container_id, parent_id, kind, enc_name,
             name_key_version, name_mac, created_by)
         VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)",
    )
    .bind(&id)
    .bind(CONTAINER)
    .bind(&container.id)
    .bind(parent)
    .bind(tree::FILE)
    .bind(&req.name.enc_name)
    .bind(i64::from(req.name.name_key_version))
    .bind(&req.name.name_mac)
    .bind(ctx.user_id)
    .execute(&mut *tx)
    .await?;
    tree::insert_key(&mut tx, container, &key).await?;
    add_copy(
        &mut tx,
        container,
        ctx,
        &id,
        parent,
        &req.version,
        vec![key],
        true,
    )
    .await?;
    let row = tree::entry_in(&mut tx, container, &id).await?;
    let out = views::entry_out(&mut tx, row).await?;
    tx.commit().await?;
    changes::wake();
    Ok(out)
}

/// Put a version that isn't current in the trash (e.g. a conflict the user
/// doesn't want). It's purged with the trash retention.
pub async fn dismiss(pool: &DbPool, container: &Container, id: &str) -> Result<(), AppError> {
    let mut tx = pool.begin().await?;
    let v = version_in(&mut tx, container, id).await?;
    let e = tree::entry_in(&mut tx, container, &v.entry_id).await?;
    if e.current_version_id.as_deref() == Some(id) {
        return Err(AppError::Conflict(
            "This is the current version. Make another one current first.".into(),
        ));
    }
    sqlx::query(
        "UPDATE e2ee_versions SET deleted_at = strftime('%Y-%m-%dT%H:%M:%SZ', 'now')
         WHERE id = ? AND deleted_at IS NULL",
    )
    .bind(id)
    .execute(&mut *tx)
    .await?;
    tree::touch(&mut tx, container, &e.id).await?;
    changes::record_target(&mut tx, CONTAINER, &container.id, &e.id, changes::CHANGED).await?;
    tx.commit().await?;
    changes::wake();
    Ok(())
}

/// Purge versions set aside more than `retention_days` ago, releasing
/// their blobs if nothing else uses them.
pub async fn purge_dismissed(pool: &DbPool, retention_days: u64) -> Result<u64, AppError> {
    let ahead: i64 = sqlx::query_scalar(
        "SELECT COUNT(*) FROM e2ee_versions
         WHERE deleted_at > strftime('%Y-%m-%dT%H:%M:%SZ', 'now', '+1 hour')",
    )
    .fetch_one(pool)
    .await?;
    if ahead > 0 {
        tracing::error!(
            versions = ahead,
            "E2EE versions: set aside in the future; the clock looks wrong, nothing is purged"
        );
        return Ok(0);
    }
    let due: Vec<(String, String)> = sqlx::query_as(
        "SELECT v.id, v.blob_id FROM e2ee_versions v
         JOIN e2ee_entries e ON e.id = v.entry_id
         WHERE v.deleted_at IS NOT NULL
           AND v.deleted_at <= strftime('%Y-%m-%dT%H:%M:%SZ', 'now', ?)
           AND (e.current_version_id IS NULL OR e.current_version_id != v.id)",
    )
    .bind(format!("-{retention_days} days"))
    .fetch_all(pool)
    .await?;
    let mut n = 0;
    for (id, blob) in due {
        let mut tx = pool.begin().await?;
        let done = sqlx::query("DELETE FROM e2ee_versions WHERE id = ? AND deleted_at IS NOT NULL")
            .bind(&id)
            .execute(&mut *tx)
            .await?;
        if done.rows_affected() == 1 {
            gc::release_in(&mut tx, &blob, "version_purged").await?;
            n += 1;
        }
        tx.commit().await?;
    }
    Ok(n)
}
