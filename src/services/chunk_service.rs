use std::path::{Path, PathBuf};

use base64::Engine;
use chrono::{Duration, Utc};
use hmac::{Hmac, KeyInit, Mac};
use serde::{Deserialize, Serialize};
use sha2::Sha256;
use tokio::io::AsyncWriteExt;
use tracing;
use uuid::Uuid;

use crate::config::AppConfig;
use crate::db::DbPool;
use crate::errors::AppError;
use crate::services::conditions::Precondition;
use crate::services::fs_service::{self, TargetKind, UploadResult};
use crate::services::unlock_state::UnlockState;
use crate::services::{crypto_service, quota_service, replaced_files, upload_progress};
use crate::utils::format_bytes;

const DOWNLOAD_TOKEN_VERSION: &str = "v1";
const DOWNLOAD_TOKEN_TTL_MINUTES: i64 = 10;
type HmacSha256 = Hmac<Sha256>;

#[derive(Debug, Clone)]
pub struct InitUploadParams {
    pub user_id: String,
    pub target_id: String,
    pub target_type: String,
    pub target_path: String,
    pub total_chunks: u32,
    pub total_bytes: u64,
    /// Client-supplied plaintext SHA-256. Advisory only — validated for format
    /// but not enforced server-side (the on-disk format uses a ciphertext hash).
    pub checksum_sha256: Option<String>,
}

#[derive(Debug, Clone, Serialize)]
pub struct InitUploadResult {
    pub upload_id: String,
    pub chunk_size_bytes: u64,
    pub total_chunks: u32,
    pub total_bytes: u64,
    pub expires_at: String,
}

#[derive(Debug, Clone, Serialize)]
pub struct ReceiveChunkResult {
    pub upload_id: String,
    pub chunk_index: u32,
    pub received_chunks: u32,
    pub total_chunks: u32,
}

#[derive(Debug, Clone, Serialize)]
pub struct InitDownloadResult {
    pub token: String,
    pub filename: String,
    pub mime_type: Option<String>,
    pub chunk_size_bytes: u64,
    pub total_chunks: u32,
    pub total_bytes: u64,
    pub expires_at: String,
}

#[derive(Debug)]
pub struct ChunkDownloadResult {
    pub data: Vec<u8>,
    /// SHA-256 hex digest of this chunk's plaintext bytes.
    pub checksum_sha256: String,
    pub chunk_index: u32,
    pub total_chunks: u32,
    pub total_bytes: u64,
}

#[derive(Debug, Clone)]
struct ChunkedUploadRow {
    user_id: String,
    #[allow(dead_code)]
    target_type: String,
    target_id: String,
    target_path: String,
    total_chunks: i64,
    total_bytes: i64,
    expires_at: String,
}

#[derive(Debug, Serialize, Deserialize)]
struct DownloadTokenPayload {
    v: String,
    uid: String,
    lib: String,
    path: String,
    exp: i64,
    nonce: String,
    #[serde(default = "default_target_type")]
    typ: String,
}

fn default_target_type() -> String {
    "library".to_string()
}

/// Validate that an upload_id is a well-formed UUID.  Defence-in-depth:
/// even though we always query the DB first, rejecting non-UUID strings
/// here prevents any filesystem path-traversal via crafted upload IDs.
fn validate_upload_id(upload_id: &str) -> Result<(), AppError> {
    Uuid::parse_str(upload_id).map_err(|_| AppError::NotFound)?;
    Ok(())
}

fn staging_dir(config: &AppConfig, upload_id: &str) -> PathBuf {
    PathBuf::from(config.chunks_dir()).join(upload_id)
}

fn chunk_path(config: &AppConfig, upload_id: &str, chunk_index: u32) -> PathBuf {
    staging_dir(config, upload_id).join(format!("{chunk_index:08}.chunk"))
}

fn expected_total_chunks(total_bytes: u64, chunk_size_bytes: u64) -> u32 {
    if total_bytes == 0 {
        return 1;
    }
    total_bytes.div_ceil(chunk_size_bytes) as u32
}

fn expected_chunk_len(
    total_bytes: u64,
    chunk_size_bytes: u64,
    total_chunks: u32,
    index: u32,
) -> u64 {
    if index + 1 < total_chunks {
        return chunk_size_bytes;
    }

    let prior = chunk_size_bytes.saturating_mul((total_chunks.saturating_sub(1)) as u64);
    total_bytes.saturating_sub(prior)
}

fn normalize_hex(s: &str) -> String {
    s.trim().to_ascii_lowercase()
}

fn is_valid_sha256_hex(s: &str) -> bool {
    let normalized = normalize_hex(s);
    normalized.len() == 64 && normalized.chars().all(|c| c.is_ascii_hexdigit())
}

async fn load_upload_row(
    pool: &DbPool,
    upload_id: &str,
    target_type: &str,
) -> Result<Option<ChunkedUploadRow>, AppError> {
    let row = sqlx::query_as::<_, (String, String, String, String, i64, i64, i64, String)>(
        "SELECT id, user_id, target_id, target_path, total_chunks, received_chunks, total_bytes, expires_at
         FROM chunked_uploads
         WHERE id = ? AND target_type = ?",
    )
    .bind(upload_id)
    .bind(target_type)
    .fetch_optional(pool)
    .await?;

    Ok(row.map(|r| ChunkedUploadRow {
        user_id: r.1,
        target_type: target_type.to_string(),
        target_id: r.2,
        target_path: r.3,
        total_chunks: r.4,
        total_bytes: r.6,
        expires_at: r.7,
    }))
}

async fn count_uploaded_chunks(config: &AppConfig, upload_id: &str) -> Result<u32, AppError> {
    let dir = staging_dir(config, upload_id);
    let mut count = 0u32;

    if !tokio::fs::try_exists(&dir).await.unwrap_or(false) {
        return Ok(0);
    }

    let mut rd = tokio::fs::read_dir(&dir)
        .await
        .map_err(|e| AppError::Internal(format!("Failed to list staging dir: {e}")))?;

    while let Some(entry) = rd
        .next_entry()
        .await
        .map_err(|e| AppError::Internal(format!("Failed to read staging dir entry: {e}")))?
    {
        let name = entry.file_name().to_string_lossy().to_string();
        if name.ends_with(".chunk") {
            count = count.saturating_add(1);
        }
    }

    Ok(count)
}

fn is_expired(expires_at: &str) -> bool {
    chrono::NaiveDateTime::parse_from_str(expires_at, "%Y-%m-%d %H:%M:%S")
        .map(|dt| Utc::now().naive_utc() >= dt)
        .unwrap_or(true)
}

fn sign_payload(signing_key: &[u8], payload_b64: &str) -> Result<String, AppError> {
    let mut mac = HmacSha256::new_from_slice(signing_key)
        .map_err(|e| AppError::Internal(format!("Failed to initialize HMAC signer: {e}")))?;
    mac.update(payload_b64.as_bytes());
    Ok(hex::encode(mac.finalize().into_bytes()))
}

fn build_download_token(
    signing_key: &[u8],
    user_id: &str,
    target_id: &str,
    target_type: &str,
    path: &str,
) -> Result<(String, String), AppError> {
    let expires_at = Utc::now() + Duration::minutes(DOWNLOAD_TOKEN_TTL_MINUTES);

    let payload = DownloadTokenPayload {
        v: DOWNLOAD_TOKEN_VERSION.to_string(),
        uid: user_id.to_string(),
        lib: target_id.to_string(),
        path: path.to_string(),
        exp: expires_at.timestamp(),
        nonce: Uuid::new_v4().to_string(),
        typ: target_type.to_string(),
    };

    let payload_json = serde_json::to_vec(&payload)
        .map_err(|e| AppError::Internal(format!("Failed to serialize token payload: {e}")))?;
    let payload_b64 = base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(payload_json);
    let sig = sign_payload(signing_key, &payload_b64)?;

    Ok((
        format!("{payload_b64}.{sig}"),
        expires_at.format("%Y-%m-%d %H:%M:%S").to_string(),
    ))
}

fn verify_download_token(
    signing_key: &[u8],
    token: &str,
) -> Result<DownloadTokenPayload, AppError> {
    let mut parts = token.splitn(2, '.');
    let payload_b64 = parts
        .next()
        .ok_or_else(|| AppError::Validation("Invalid download token.".into()))?;
    let sig = parts
        .next()
        .ok_or_else(|| AppError::Validation("Invalid download token.".into()))?;

    let provided_sig = hex::decode(normalize_hex(sig))
        .map_err(|_| AppError::Validation("Invalid download token signature.".into()))?;

    let mut mac = HmacSha256::new_from_slice(signing_key)
        .map_err(|e| AppError::Internal(format!("Failed to initialize HMAC verifier: {e}")))?;
    mac.update(payload_b64.as_bytes());
    mac.verify_slice(&provided_sig)
        .map_err(|_| AppError::Validation("Invalid download token signature.".into()))?;

    let payload_bytes = base64::engine::general_purpose::URL_SAFE_NO_PAD
        .decode(payload_b64)
        .map_err(|_| AppError::Validation("Invalid download token payload.".into()))?;

    let payload: DownloadTokenPayload = serde_json::from_slice(&payload_bytes)
        .map_err(|_| AppError::Validation("Invalid download token payload.".into()))?;

    if payload.v != DOWNLOAD_TOKEN_VERSION {
        return Err(AppError::Validation(
            "Unsupported download token version.".into(),
        ));
    }

    if Utc::now().timestamp() >= payload.exp {
        return Err(AppError::Validation("Download token expired.".into()));
    }

    Ok(payload)
}

fn filename_from_target_path(path: &str) -> String {
    Path::new(path)
        .file_name()
        .and_then(|s| s.to_str())
        .map(|s| s.to_string())
        .unwrap_or_else(|| "file.bin".to_string())
}

pub async fn init_upload(
    pool: &DbPool,
    config: &AppConfig,
    params: InitUploadParams,
) -> Result<InitUploadResult, AppError> {
    if params.target_path.trim().is_empty() {
        return Err(AppError::Validation(
            "Target path must not be empty.".into(),
        ));
    }
    if params.target_path.ends_with('/') {
        return Err(AppError::Validation(
            "Target path must include a filename, not a directory.".into(),
        ));
    }
    if params.total_chunks == 0 {
        return Err(AppError::Validation(
            "total_chunks must be greater than zero.".into(),
        ));
    }
    if params.total_bytes <= config.chunk_size_bytes {
        return Err(AppError::Validation(
            "File is small enough for single-request upload; use /api/v1/library/upload instead."
                .into(),
        ));
    }
    let config = &crate::services::settings::effective(pool, config).await?;
    if params.total_bytes > config.max_upload_bytes {
        return Err(AppError::Validation(format!(
            "File exceeds maximum allowed upload size of {}.",
            format_bytes(config.max_upload_bytes)
        )));
    }
    if let Some(ref checksum) = params.checksum_sha256 {
        if !is_valid_sha256_hex(checksum) {
            return Err(AppError::Validation(
                "checksum_sha256 must be a 64-character SHA-256 hex string.".into(),
            ));
        }
    }

    let expected_chunks = expected_total_chunks(params.total_bytes, config.chunk_size_bytes);
    if params.total_chunks != expected_chunks {
        return Err(AppError::Validation(format!(
            "total_chunks mismatch: expected {}, got {}.",
            expected_chunks, params.total_chunks
        )));
    }

    // Reserve room up front: in-progress uploads count toward the quota, so
    // several parallel uploads can't jointly overshoot it.
    let kind = TargetKind::parse(&params.target_type)
        .ok_or_else(|| AppError::Validation("Unknown upload target.".into()))?;
    quota_service::ensure_room(
        pool,
        config,
        kind,
        &params.target_id,
        quota_service::estimated_disk_size(params.total_bytes, config.chunk_size_bytes),
        Some(&params.target_path),
        None,
    )
    .await?;

    let upload_id = Uuid::new_v4().to_string();
    let expires_at = Utc::now() + Duration::hours(config.chunk_upload_expiry_hours as i64);
    let expires_at_str = expires_at.format("%Y-%m-%d %H:%M:%S").to_string();
    let filename = filename_from_target_path(&params.target_path);

    tokio::fs::create_dir_all(staging_dir(config, &upload_id))
        .await
        .map_err(|e| AppError::Internal(format!("Failed to create staging directory: {e}")))?;

    sqlx::query(
        "INSERT INTO chunked_uploads
         (id, user_id, target_type, target_id, target_path, filename, total_chunks, received_chunks, total_bytes, checksum, expires_at)
         VALUES (?, ?, ?, ?, ?, ?, ?, 0, ?, ?, ?)",
    )
    .bind(&upload_id)
    .bind(&params.user_id)
    .bind(&params.target_type)
    .bind(&params.target_id)
    .bind(&params.target_path)
    .bind(&filename)
    .bind(params.total_chunks as i64)
    .bind(params.total_bytes as i64)
    .bind(params.checksum_sha256.map(|s| normalize_hex(&s)))
    .bind(&expires_at_str)
    .execute(pool)
    .await?;

    Ok(InitUploadResult {
        upload_id,
        chunk_size_bytes: config.chunk_size_bytes,
        total_chunks: params.total_chunks,
        total_bytes: params.total_bytes,
        expires_at: expires_at_str,
    })
}

#[allow(clippy::too_many_arguments)]
pub async fn receive_chunk(
    pool: &DbPool,
    config: &AppConfig,
    user_id: &str,
    target_id: &str,
    target_type: &str,
    upload_id: &str,
    chunk_index: u32,
    data: &[u8],
) -> Result<ReceiveChunkResult, AppError> {
    validate_upload_id(upload_id)?;
    let row = load_upload_row(pool, upload_id, target_type)
        .await?
        .ok_or(AppError::NotFound)?;

    if row.user_id != user_id || row.target_id != target_id {
        return Err(AppError::NotFound);
    }
    if is_expired(&row.expires_at) {
        return Err(AppError::Validation("Upload session has expired.".into()));
    }

    let total_chunks = row.total_chunks as u32;
    if chunk_index >= total_chunks {
        return Err(AppError::Validation("chunk_index out of range.".into()));
    }

    let expected_len = expected_chunk_len(
        row.total_bytes as u64,
        config.chunk_size_bytes,
        total_chunks,
        chunk_index,
    );
    if data.len() as u64 != expected_len {
        return Err(AppError::Validation(format!(
            "Chunk size mismatch for index {}: expected {} bytes, got {} bytes.",
            chunk_index,
            expected_len,
            data.len()
        )));
    }

    tokio::fs::create_dir_all(staging_dir(config, upload_id))
        .await
        .map_err(|e| AppError::Internal(format!("Failed to ensure staging directory: {e}")))?;

    let path = chunk_path(config, upload_id, chunk_index);
    if tokio::fs::try_exists(&path).await.unwrap_or(false) {
        return Err(AppError::Conflict("Chunk already uploaded.".into()));
    }
    // Written under a temporary name and published once synced, so a
    // `.chunk` file is always complete: a crash or a full disk mid-write
    // used to leave a short chunk that blocked every retry ("already
    // uploaded") and failed the upload at the very end.
    let tmp = path.with_extension(format!("{}.part", uuid::Uuid::new_v4().simple()));
    let written = async {
        let mut file = tokio::fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(&tmp)
            .await?;
        file.write_all(data).await?;
        file.flush().await?;
        file.sync_data().await
    }
    .await;
    if let Err(e) = written {
        let _ = tokio::fs::remove_file(&tmp).await;
        return Err(AppError::Internal(format!("Failed to write chunk: {e}")));
    }
    let published = publish_chunk(&tmp, &path).await;
    let _ = tokio::fs::remove_file(&tmp).await;
    match published {
        Ok(()) => {}
        Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => {
            return Err(AppError::Conflict("Chunk already uploaded.".into()))
        }
        Err(e) => return Err(AppError::Internal(format!("Failed to store chunk: {e}"))),
    }

    let received_chunks = count_uploaded_chunks(config, upload_id).await?;
    sqlx::query("UPDATE chunked_uploads SET received_chunks = ? WHERE id = ?")
        .bind(received_chunks as i64)
        .bind(upload_id)
        .execute(pool)
        .await?;

    Ok(ReceiveChunkResult {
        upload_id: upload_id.to_string(),
        chunk_index,
        received_chunks,
        total_chunks,
    })
}

/// Give a fully written chunk its final name without replacing one that
/// arrived meanwhile (a hard link fails if the name is taken). Falls back to a
/// checked rename where hard links aren't available.
async fn publish_chunk(tmp: &std::path::Path, path: &std::path::Path) -> std::io::Result<()> {
    match tokio::fs::hard_link(tmp, path).await {
        Ok(()) => Ok(()),
        Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => Err(e),
        Err(_) if tokio::fs::try_exists(path).await.unwrap_or(false) => Err(std::io::Error::new(
            std::io::ErrorKind::AlreadyExists,
            "chunk exists",
        )),
        Err(_) => tokio::fs::rename(tmp, path).await,
    }
}

#[allow(clippy::too_many_arguments)]
pub async fn complete_upload(
    pool: &DbPool,
    config: &AppConfig,
    unlock_state: &UnlockState,
    user_id: &str,
    target_id: &str,
    target_type: &str,
    upload_id: &str,
    write_verify: bool,
    condition: &Precondition,
) -> Result<UploadResult, AppError> {
    validate_upload_id(upload_id)?;
    let row = load_upload_row(pool, upload_id, target_type)
        .await?
        .ok_or(AppError::NotFound)?;

    if row.user_id != user_id || row.target_id != target_id {
        return Err(AppError::NotFound);
    }
    if is_expired(&row.expires_at) {
        return Err(AppError::Validation("Upload session has expired.".into()));
    }

    let total_chunks = row.total_chunks as u32;
    let total_bytes = row.total_bytes as u64;

    // Build ordered list of chunk paths — do NOT read them into memory.
    let chunk_paths: Vec<PathBuf> = (0..total_chunks)
        .map(|idx| chunk_path(config, upload_id, idx))
        .collect();

    // Verify every chunk file is present before we start writing.
    for (idx, path) in chunk_paths.iter().enumerate() {
        if !tokio::fs::try_exists(path).await.unwrap_or(false) {
            return Err(AppError::Validation(format!("Missing chunk {}.", idx)));
        }
    }

    // Space was reserved at init; check again in case the quota was lowered
    // or other writes landed since (this upload's own reservation excluded).
    let kind = TargetKind::parse(target_type)
        .ok_or_else(|| AppError::Validation("Unknown upload target.".into()))?;
    quota_service::ensure_room(
        pool,
        config,
        kind,
        target_id,
        quota_service::estimated_disk_size(total_bytes, config.chunk_size_bytes),
        Some(&row.target_path),
        Some(upload_id),
    )
    .await?;

    // Streaming encrypt: reads each chunk file, encrypts segment-by-segment,
    // and writes the STREAM format. RAM stays bounded to one chunk.
    // The tracker lets the client poll progress (`upload_progress::snapshot`).
    let Some(tracker) = upload_progress::start(upload_id, user_id, total_bytes) else {
        return Err(AppError::Conflict(
            "This upload is already being completed.".into(),
        ));
    };
    // Whatever this replaces is kept in the trash, and an upload whose
    // condition fails is kept as a conflict copy (see `replaced_files`).
    let tracker_ref = &tracker;
    let chunks = &chunk_paths;
    let write = move |path: String| async move {
        if target_type == "space" {
            fs_service::upload_space_file_streaming(
                config,
                unlock_state,
                target_id,
                &path,
                chunks,
                total_bytes,
                write_verify,
                Some(tracker_ref),
            )
            .await
        } else {
            fs_service::upload_file_streaming(
                config,
                unlock_state,
                target_id,
                &path,
                chunks,
                total_bytes,
                write_verify,
                Some(tracker_ref),
            )
            .await
        }
    };
    let result = replaced_files::replacing_if(
        pool,
        config,
        kind,
        target_id,
        &row.target_path,
        Some(user_id),
        condition,
        write,
    )
    .await;
    // A conflict copy used the chunks too, so the session is done either way.
    let finished = matches!(result, Ok(_) | Err(AppError::PreconditionFailed(_)));
    drop(tracker);
    if !finished {
        return result;
    }
    let _ = tokio::fs::remove_dir_all(staging_dir(config, upload_id)).await;
    let _ = sqlx::query("DELETE FROM chunked_uploads WHERE id = ?")
        .bind(upload_id)
        .execute(pool)
        .await;

    result
}

pub async fn cancel_upload(
    pool: &DbPool,
    config: &AppConfig,
    user_id: &str,
    target_id: &str,
    target_type: &str,
    upload_id: &str,
) -> Result<(), AppError> {
    validate_upload_id(upload_id)?;
    let row = load_upload_row(pool, upload_id, target_type)
        .await?
        .ok_or(AppError::NotFound)?;

    if row.user_id != user_id || row.target_id != target_id {
        return Err(AppError::NotFound);
    }

    let _ = tokio::fs::remove_dir_all(staging_dir(config, upload_id)).await;
    sqlx::query("DELETE FROM chunked_uploads WHERE id = ?")
        .bind(upload_id)
        .execute(pool)
        .await?;

    Ok(())
}

pub async fn init_download(
    config: &AppConfig,
    unlock_state: &UnlockState,
    user_id: &str,
    target_id: &str,
    kind: TargetKind,
    path: &str,
) -> Result<InitDownloadResult, AppError> {
    // Resolve and size the file without decrypting it.
    let file =
        fs_service::resolve_readable_file(config, unlock_state, kind, target_id, path).await?;
    let total_bytes = file.plaintext_size;
    let total_chunks = expected_total_chunks(total_bytes, config.chunk_size_bytes);
    let (token, expires_at) = build_download_token(
        &config.download_token_key(),
        user_id,
        target_id,
        kind.as_str(),
        path,
    )?;

    Ok(InitDownloadResult {
        token,
        filename: file.filename,
        mime_type: file.mime_type,
        chunk_size_bytes: config.chunk_size_bytes,
        total_chunks,
        total_bytes,
        expires_at,
    })
}

/// Serve one plaintext chunk of a token-authorized file.
///
/// The token must have been issued to `user_id` *for this exact target*
/// (`kind` + `target_id`). Callers pass the target they have just
/// authorized (e.g. via a space-permission guard), so a token minted for one
/// space can't be replayed through another space's route, and a user whose
/// access was revoked is rejected by that guard on the very next chunk.
///
/// Only the encrypted segments overlapping the chunk are read and decrypted.
pub async fn serve_chunk(
    config: &AppConfig,
    unlock_state: &UnlockState,
    user_id: &str,
    kind: TargetKind,
    target_id: &str,
    token: &str,
    chunk_index: u32,
) -> Result<ChunkDownloadResult, AppError> {
    let payload = verify_download_token(&config.download_token_key(), token)?;
    if payload.uid != user_id
        || TargetKind::parse(&payload.typ) != Some(kind)
        || payload.lib != target_id
    {
        return Err(AppError::Forbidden);
    }

    let file =
        fs_service::resolve_readable_file(config, unlock_state, kind, target_id, &payload.path)
            .await?;
    let total_bytes = file.plaintext_size;
    let total_chunks = expected_total_chunks(total_bytes, config.chunk_size_bytes);

    if chunk_index >= total_chunks {
        return Err(AppError::Validation("chunk_index out of range.".into()));
    }

    let start = (chunk_index as u64).saturating_mul(config.chunk_size_bytes);
    let end = start
        .saturating_add(config.chunk_size_bytes)
        .min(total_bytes);
    let data = crypto_service::read_plaintext_range(&file.data_key, &file.path, start, end).await?;
    let checksum_sha256 = hex::encode(crypto_service::sha256_bytes(&data));

    Ok(ChunkDownloadResult {
        data,
        checksum_sha256,
        chunk_index,
        total_chunks,
        total_bytes,
    })
}

/// Remove expired chunked upload sessions and their staging directories.
///
/// Call this during server startup and periodically to reclaim disk space
/// from abandoned uploads.
pub async fn cleanup_expired_uploads(pool: &DbPool, config: &AppConfig) -> Result<u64, AppError> {
    let now = Utc::now().format("%Y-%m-%d %H:%M:%S").to_string();

    let rows: Vec<(String,)> =
        sqlx::query_as("SELECT id FROM chunked_uploads WHERE expires_at < ?")
            .bind(&now)
            .fetch_all(pool)
            .await?;

    let mut cleaned = 0u64;
    for (upload_id,) in &rows {
        // Expired while its `complete` is still encrypting: leave it be.
        if upload_progress::is_active(upload_id) {
            continue;
        }
        let dir = staging_dir(config, upload_id);
        if tokio::fs::try_exists(&dir).await.unwrap_or(false) {
            let _ = tokio::fs::remove_dir_all(&dir).await;
        }
        let _ = sqlx::query("DELETE FROM chunked_uploads WHERE id = ?")
            .bind(upload_id)
            .execute(pool)
            .await;
        cleaned += 1;
    }

    if cleaned > 0 {
        tracing::info!(
            count = cleaned,
            "Cleaned up expired chunked upload sessions"
        );
    }

    Ok(cleaned)
}

#[cfg(test)]
mod token_binding_tests {
    use super::*;

    fn config() -> AppConfig {
        AppConfig {
            secret_key: "test-key-not-real".into(),
            data_dir: "/nonexistent".into(),
            db_dir: "/nonexistent".into(),
            default_quota_bytes: 1,
            max_upload_bytes: 1,
            session_expiry_hours: 1,
            chunk_size_bytes: 1024,
            chunk_upload_expiry_hours: 1,
            max_parallel_chunks: 1,
            integrity_scan_enabled: false,
            integrity_scan_interval_hours: 1,
            registration_enabled: true,
            secure_cookies: false,
            trash_retention_days: 30,
        }
    }

    /// HMAC-SHA256 output must not change across upgrades, or download
    /// links issued just before a restart would stop working.
    #[test]
    fn kat_sign_payload() {
        assert_eq!(
            sign_payload(&[0x42; 32], "eyJ2IjoiMSJ9").unwrap(),
            "e1fb07268ad192710be81833b8456848ab96f914647b1672f7b54292368cf812"
        );
    }

    fn token_for(cfg: &AppConfig, uid: &str, target: &str, kind: TargetKind) -> String {
        build_download_token(
            &cfg.download_token_key(),
            uid,
            target,
            kind.as_str(),
            "f.bin",
        )
        .unwrap()
        .0
    }

    #[tokio::test]
    async fn token_rejected_for_other_target_or_kind() {
        let cfg = config();
        let unlock = UnlockState::new();
        let token = token_for(&cfg, "u1", "space-a", TargetKind::Space);

        // Same user, different space.
        let r = serve_chunk(&cfg, &unlock, "u1", TargetKind::Space, "space-b", &token, 0).await;
        assert!(matches!(r, Err(AppError::Forbidden)));

        // Same id, but replayed through the library route.
        let r = serve_chunk(
            &cfg,
            &unlock,
            "u1",
            TargetKind::Library,
            "space-a",
            &token,
            0,
        )
        .await;
        assert!(matches!(r, Err(AppError::Forbidden)));

        // Different user.
        let r = serve_chunk(&cfg, &unlock, "u2", TargetKind::Space, "space-a", &token, 0).await;
        assert!(matches!(r, Err(AppError::Forbidden)));
    }

    #[test]
    fn token_signed_with_raw_secret_is_rejected() {
        // Tokens must be signed with the derived subkey, not the raw secret.
        let cfg = config();
        let forged =
            build_download_token(cfg.secret_key.as_bytes(), "u1", "lib", "library", "f.bin")
                .unwrap()
                .0;
        assert!(verify_download_token(&cfg.download_token_key(), &forged).is_err());
    }
}
