//! Upload sessions for E2EE files (e2ee.md §7.1).
//!
//! 1. Start: the client names the entry (existing, or new) and the version
//!    it's writing, and declares the ciphertext size. Quota is reserved for
//!    it until the session ends (`507` when there isn't room).
//! 2. Transport chunks (byte ranges of the ciphertext, independent of the
//!    format's crypto chunks) are staged on local disk. Each one is written
//!    under its own name, synced, then recorded with the SHA-256 the server
//!    computed; only a recorded chunk counts. Sending a chunk again is fine
//!    if it's identical, and `409 chunk_differs` otherwise.
//! 3. The commit (`commit.rs`) assembles them into one blob.
//!
//! The server counts every byte itself and never trusts a size the client
//! states: chunk lengths must follow from the declared size, and the blob
//! is checked again as a whole. A session that isn't committed within a day
//! is released with its staged chunks and its blob, if it got that far.

use std::path::{Path, PathBuf};

use irondrive_crypto::Id;
use rocket::http::Status;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use sqlx::SqliteConnection;
use tokio::io::AsyncWriteExt;

use super::tree::{self, Container};
use super::{coded, malformed, parse_id};
use crate::config::AppConfig;
use crate::db::DbPool;
use crate::errors::AppError;
use crate::models::user::User;
use crate::services::blobs::gc;
use crate::services::quota_service;

pub const UPLOADING: &str = "uploading";
pub const ASSEMBLED: &str = "assembled";
pub const COMMITTED: &str = "committed";
pub const RELEASED: &str = "released";

/// Hours an upload, or a staged blob after `409 name_taken`, is kept.
pub const EXPIRY_HOURS: i64 = 24;

/// Smallest possible blob: the shortest header and one empty chunk.
const MIN_BLOB: u64 = 114 + 117 * 2 + 16;

#[derive(Debug, Clone, Deserialize)]
pub struct StartRequest {
    pub container_id: String,
    pub entry_id: String,
    pub version_id: String,
    /// Ciphertext bytes, header included.
    pub size: u64,
}

#[derive(Debug, Clone, sqlx::FromRow)]
pub struct UploadRow {
    pub id: String,
    pub user_id: String,
    pub container_id: String,
    pub entry_id: String,
    pub version_id: String,
    pub size: i64,
    pub chunk_size: i64,
    pub state: String,
    pub blob_id: Option<String>,
    pub expires_at: String,
}

impl UploadRow {
    pub fn total_chunks(&self) -> i64 {
        let (size, chunk) = (
            u64::try_from(self.size).unwrap_or(0),
            u64::try_from(self.chunk_size).unwrap_or(0),
        );
        if chunk == 0 {
            return 0;
        }
        i64::try_from(size.div_ceil(chunk)).unwrap_or(0)
    }

    fn chunk_len(&self, index: i64) -> i64 {
        if index + 1 == self.total_chunks() {
            self.size - index * self.chunk_size
        } else {
            self.chunk_size
        }
    }
}

#[derive(Debug, Clone, Serialize, sqlx::FromRow)]
pub struct ChunkOut {
    pub index: i64,
    pub size: i64,
    pub sha256: String,
}

#[derive(Debug, Clone, Serialize)]
pub struct UploadOut {
    pub upload_id: String,
    pub container_id: String,
    pub entry_id: String,
    pub version_id: String,
    pub size: i64,
    pub chunk_size: i64,
    pub total_chunks: i64,
    pub state: String,
    /// Chunks the server has, with the SHA-256 it computed, so a resuming
    /// client can compare them with what it encrypts again.
    pub received: Vec<ChunkOut>,
    pub expires_at: String,
}

const COLUMNS: &str =
    "id, user_id, container_id, entry_id, version_id, size, chunk_size, state, blob_id, expires_at";

pub async fn find<'c, E>(db: E, id: &str) -> Result<Option<UploadRow>, AppError>
where
    E: sqlx::Executor<'c, Database = sqlx::Sqlite>,
{
    Ok(sqlx::query_as::<_, UploadRow>(sqlx::AssertSqlSafe(format!(
        "SELECT {COLUMNS} FROM e2ee_uploads WHERE id = ?"
    )))
    .bind(id)
    .fetch_optional(db)
    .await?)
}

/// The caller's session, still open (not committed, released or expired).
pub async fn open_session(pool: &DbPool, user_id: &str, id: &str) -> Result<UploadRow, AppError> {
    let row = find(pool, id)
        .await?
        .filter(|r| r.user_id == user_id)
        .ok_or(AppError::NotFound)?;
    let expired = chrono::DateTime::parse_from_rfc3339(&row.expires_at)
        .map(|t| t < chrono::Utc::now())
        .unwrap_or(true);
    if expired || (row.state != UPLOADING && row.state != ASSEMBLED) {
        return Err(coded(
            Status::Gone,
            "upload_closed",
            "This upload was finished, cancelled or has expired. Start a new one.",
        ));
    }
    Ok(row)
}

async fn chunks(pool: &DbPool, upload_id: &str) -> Result<Vec<ChunkOut>, AppError> {
    Ok(sqlx::query_as::<_, ChunkOut>(
        "SELECT idx AS \"index\", size, sha256 FROM e2ee_upload_chunks
         WHERE upload_id = ? ORDER BY idx",
    )
    .bind(upload_id)
    .fetch_all(pool)
    .await?)
}

pub async fn out(pool: &DbPool, row: &UploadRow) -> Result<UploadOut, AppError> {
    Ok(UploadOut {
        upload_id: row.id.clone(),
        container_id: row.container_id.clone(),
        entry_id: row.entry_id.clone(),
        version_id: row.version_id.clone(),
        size: row.size,
        chunk_size: row.chunk_size,
        total_chunks: row.total_chunks(),
        state: row.state.clone(),
        received: chunks(pool, &row.id).await?,
        expires_at: row.expires_at.clone(),
    })
}

/// Largest ciphertext accepted: the plaintext limit plus the format's
/// overhead (16 bytes per chunk of at least 64 KiB, and the header).
pub fn max_size(config: &AppConfig) -> u64 {
    config
        .max_upload_bytes
        .saturating_add(config.max_upload_bytes / 4096)
        .saturating_add(65_536 + 16)
}

pub fn staging_dir(config: &AppConfig, upload_id: &str) -> PathBuf {
    Path::new(&config.data_dir)
        .join(".e2ee-uploads")
        .join(upload_id)
}

fn new_id(field: &str, text: &str) -> Result<String, AppError> {
    let id: Id = parse_id(field, text)?;
    if id.is_nil() {
        return Err(malformed(field));
    }
    Ok(id.to_hyphenated())
}

/// Start a session in `container`.
pub async fn start(
    pool: &DbPool,
    config: &AppConfig,
    user_id: &str,
    container: &Container,
    req: &StartRequest,
) -> Result<UploadOut, AppError> {
    let entry_id = new_id("entry_id", &req.entry_id)?;
    let version_id = new_id("version_id", &req.version_id)?;
    if req.size < MIN_BLOB {
        return Err(malformed("size"));
    }
    let config = &crate::services::settings::effective(pool, config).await?;
    if req.size > max_size(config) {
        return Err(AppError::PayloadTooLarge(
            "This file is larger than the server's upload limit.".into(),
        ));
    }
    let size = i64::try_from(req.size).map_err(|_| malformed("size"))?;
    let id = uuid::Uuid::new_v4().to_string();

    let mut tx = pool.begin().await?;
    // The insert comes first: it takes the write lock, so quota checks of
    // sessions started at the same time run one after the other.
    let inserted = sqlx::query(sqlx::AssertSqlSafe(format!(
        "INSERT INTO e2ee_uploads (id, user_id, container_id, entry_id, version_id, size,
             chunk_size, state, expires_at)
         VALUES (?, ?, ?, ?, ?, ?, ?, '{UPLOADING}',
             strftime('%Y-%m-%dT%H:%M:%SZ', 'now', '+{EXPIRY_HOURS} hours'))
         ON CONFLICT DO NOTHING"
    )))
    .bind(&id)
    .bind(user_id)
    .bind(&container.id)
    .bind(&entry_id)
    .bind(&version_id)
    .bind(size)
    .bind(i64::try_from(config.chunk_size_bytes.max(1)).unwrap_or(i64::MAX))
    .execute(&mut *tx)
    .await?;
    let version_taken: Option<i64> = sqlx::query_scalar("SELECT 1 FROM e2ee_versions WHERE id = ?")
        .bind(&version_id)
        .fetch_optional(&mut *tx)
        .await?;
    if inserted.rows_affected() != 1 || version_taken.is_some() {
        return Err(AppError::Conflict(
            "This version ID is taken. Use a new one.".into(),
        ));
    }
    check_target(&mut tx, container, &entry_id).await?;

    let owner = User::find_by_id(pool, &container.owner_id)
        .await?
        .ok_or(AppError::NotFound)?;
    let quota = u64::try_from(owner.quota_bytes).unwrap_or(0);
    // Read through the pool: it doesn't see this uncommitted session, and
    // every committed one is counted.
    let used = quota_service::usage_for_user(pool, config, &owner.id, None)
        .await?
        .total();
    if used.saturating_add(req.size) > quota {
        return Err(AppError::QuotaExceeded {
            needed: req.size,
            available: quota.saturating_sub(used),
        });
    }
    tx.commit().await?;
    let row = find(pool, &id)
        .await?
        .ok_or_else(|| AppError::Internal("Upload session vanished".into()))?;
    out(pool, &row).await
}

/// The entry an upload writes: a live file of `container`, or an ID that
/// isn't used yet (a new file, created by the commit).
async fn check_target(
    conn: &mut SqliteConnection,
    container: &Container,
    entry_id: &str,
) -> Result<(), AppError> {
    if entry_id == container.id {
        return Err(malformed("entry_id"));
    }
    match tree::entry(&mut *conn, entry_id).await? {
        Some(e) if e.container_id != container.id => Err(AppError::Conflict(
            "This entry ID is taken. Use a new one.".into(),
        )),
        Some(e) if e.is_folder() => Err(AppError::Validation("This is a folder.".into())),
        Some(e) if e.deleted_at.is_some() => Err(tree::in_trash()),
        Some(_) => Ok(()),
        None => {
            let library: Option<i64> =
                sqlx::query_scalar("SELECT 1 FROM e2ee_libraries WHERE id = ?")
                    .bind(entry_id)
                    .fetch_optional(&mut *conn)
                    .await?;
            if library.is_some() {
                return Err(malformed("entry_id"));
            }
            Ok(())
        }
    }
}

fn hex_sha256(data: &[u8]) -> String {
    hex::encode(Sha256::digest(data))
}

async fn sync_dir(dir: &Path) -> std::io::Result<()> {
    tokio::fs::File::open(dir).await?.sync_all().await
}

async fn chunk_row(
    pool: &DbPool,
    upload_id: &str,
    index: i64,
) -> Result<Option<ChunkOut>, AppError> {
    Ok(sqlx::query_as::<_, ChunkOut>(
        "SELECT idx AS \"index\", size, sha256 FROM e2ee_upload_chunks WHERE upload_id = ? AND idx = ?",
    )
    .bind(upload_id)
    .bind(index)
    .fetch_optional(pool)
    .await?)
}

fn chunk_differs() -> AppError {
    coded(
        Status::Conflict,
        "chunk_differs",
        "This chunk was already received with different bytes. Start a new upload.",
    )
}

/// Store one transport chunk.
pub async fn receive_chunk(
    pool: &DbPool,
    config: &AppConfig,
    user_id: &str,
    upload_id: &str,
    index: i64,
    data: &[u8],
) -> Result<ChunkOut, AppError> {
    let row = open_session(pool, user_id, upload_id).await?;
    if row.state != UPLOADING {
        return Err(AppError::Conflict(
            "This upload is complete. Commit it.".into(),
        ));
    }
    if index < 0 || index >= row.total_chunks() {
        return Err(AppError::Validation("Chunk index out of range.".into()));
    }
    let expected = row.chunk_len(index);
    if data.len() as i64 != expected {
        return Err(AppError::Validation(format!(
            "Chunk {index} must be {expected} bytes, not {}.",
            data.len()
        )));
    }
    let sha256 = hex_sha256(data);
    if let Some(have) = chunk_row(pool, upload_id, index).await? {
        return if have.sha256 == sha256 {
            Ok(have)
        } else {
            Err(chunk_differs())
        };
    }

    let dir = staging_dir(config, upload_id);
    tokio::fs::create_dir_all(&dir).await?;
    let name = format!("{index}.{}.chunk", uuid::Uuid::new_v4().simple());
    let path = dir.join(&name);
    let written = async {
        let mut file = tokio::fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(&path)
            .await?;
        file.write_all(data).await?;
        file.flush().await?;
        file.sync_all().await?;
        sync_dir(&dir).await
    }
    .await;
    if let Err(e) = written {
        let _ = tokio::fs::remove_file(&path).await;
        return Err(AppError::Internal(format!("Failed to stage a chunk: {e}")));
    }
    // Recorded only if the session is still uploading and nobody recorded
    // this chunk meanwhile.
    let done = sqlx::query(sqlx::AssertSqlSafe(format!(
        "INSERT INTO e2ee_upload_chunks (upload_id, idx, size, sha256, file)
         SELECT ?1, ?2, ?3, ?4, ?5
         WHERE EXISTS (SELECT 1 FROM e2ee_uploads WHERE id = ?1 AND state = '{UPLOADING}')
         ON CONFLICT DO NOTHING"
    )))
    .bind(upload_id)
    .bind(index)
    .bind(expected)
    .bind(&sha256)
    .bind(&name)
    .execute(pool)
    .await?;
    if done.rows_affected() == 1 {
        return Ok(ChunkOut {
            index,
            size: expected,
            sha256,
        });
    }
    let _ = tokio::fs::remove_file(&path).await;
    match chunk_row(pool, upload_id, index).await? {
        Some(have) if have.sha256 == sha256 => Ok(have),
        Some(_) => Err(chunk_differs()),
        None => Err(AppError::NotFound),
    }
}

/// Staged chunk files in order, after checking every chunk is there.
pub async fn chunk_files(
    pool: &DbPool,
    config: &AppConfig,
    row: &UploadRow,
) -> Result<Vec<(PathBuf, String)>, AppError> {
    let files: Vec<(i64, String, String)> = sqlx::query_as(
        "SELECT idx, file, sha256 FROM e2ee_upload_chunks WHERE upload_id = ? ORDER BY idx",
    )
    .bind(&row.id)
    .fetch_all(pool)
    .await?;
    let have: Vec<i64> = files.iter().map(|f| f.0).collect();
    let missing: Vec<i64> = (0..row.total_chunks())
        .filter(|i| !have.contains(i))
        .collect();
    if !missing.is_empty() {
        return Err(AppError::Detailed {
            status: Status::Conflict,
            code: "upload_incomplete",
            message: "Some chunks haven't arrived yet.".into(),
            details: serde_json::json!({ "missing": missing }),
        });
    }
    let dir = staging_dir(config, &row.id);
    Ok(files
        .into_iter()
        .map(|(_, file, sha)| (dir.join(file), sha))
        .collect())
}

/// End a session that wasn't committed: it stops counting toward quota,
/// and its staged blob, if any, is released.
///
/// `row` may be older than the session: a commit can have assembled it
/// since. The blob is taken from the session as the update leaves it, under
/// the write lock, so it's never left unreleased (and counting toward
/// quota) without a session pointing at it.
pub async fn release_in(
    conn: &mut SqliteConnection,
    row: &UploadRow,
    reason: &str,
) -> Result<bool, AppError> {
    let blob: Option<Option<String>> = sqlx::query_scalar(sqlx::AssertSqlSafe(format!(
        "UPDATE e2ee_uploads SET state = '{RELEASED}'
         WHERE id = ? AND state IN ('{UPLOADING}', '{ASSEMBLED}')
         RETURNING blob_id"
    )))
    .bind(&row.id)
    .fetch_optional(&mut *conn)
    .await?;
    let Some(blob) = blob else {
        return Ok(false);
    };
    sqlx::query("UPDATE e2ee_uploads SET blob_id = NULL WHERE id = ?")
        .bind(&row.id)
        .execute(&mut *conn)
        .await?;
    if let Some(blob) = blob {
        gc::release_in(conn, &blob, reason).await?;
    }
    Ok(true)
}

/// Remove a closed session's staging folder: its chunks belong to it alone.
pub async fn remove_staging(config: &AppConfig, upload_id: &str) {
    let dir = staging_dir(config, upload_id);
    match tokio::fs::remove_dir_all(&dir).await {
        Ok(()) => {}
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
        Err(e) => {
            tracing::warn!(upload_id, error = %e, "Could not remove an E2EE upload's staged chunks")
        }
    }
}

/// Cancel the caller's session.
pub async fn cancel(
    pool: &DbPool,
    config: &AppConfig,
    user_id: &str,
    upload_id: &str,
) -> Result<(), AppError> {
    let row = open_session(pool, user_id, upload_id).await?;
    let mut tx = pool.begin().await?;
    release_in(&mut tx, &row, "upload_cancelled").await?;
    tx.commit().await?;
    remove_staging(config, upload_id).await;
    Ok(())
}

/// Release sessions past their expiry, and remove the staged chunks of
/// closed ones. Returns how many were released.
pub async fn release_expired(pool: &DbPool, config: &AppConfig) -> Result<u64, AppError> {
    let due: Vec<UploadRow> = sqlx::query_as::<_, UploadRow>(sqlx::AssertSqlSafe(format!(
        "SELECT {COLUMNS} FROM e2ee_uploads
         WHERE state IN ('{UPLOADING}', '{ASSEMBLED}')
           AND expires_at < strftime('%Y-%m-%dT%H:%M:%SZ', 'now')"
    )))
    .fetch_all(pool)
    .await?;
    let mut released = 0;
    for row in &due {
        let mut tx = pool.begin().await?;
        if release_in(&mut tx, row, "upload_expired").await? {
            released += 1;
        }
        tx.commit().await?;
    }
    // Staging folders of closed sessions. (A folder always has its row:
    // the row is written first.)
    let mut dirs =
        match tokio::fs::read_dir(Path::new(&config.data_dir).join(".e2ee-uploads")).await {
            Ok(d) => d,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(released),
            Err(e) => return Err(e.into()),
        };
    while let Some(entry) = dirs.next_entry().await? {
        let name = entry.file_name().to_string_lossy().into_owned();
        let state: Option<String> =
            sqlx::query_scalar("SELECT state FROM e2ee_uploads WHERE id = ?")
                .bind(&name)
                .fetch_optional(pool)
                .await?;
        if matches!(state.as_deref(), Some(COMMITTED) | Some(RELEASED)) {
            remove_staging(config, &name).await;
        }
    }
    Ok(released)
}
