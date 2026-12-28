//! The integrity scan of a blob store, without keys (e2ee.md §14,
//! storage-safety rules 3, 4 and 6).
//!
//! Every blob the database knows is read back and hashed: a missing object,
//! a different size or a different SHA-256 is recorded as an integrity
//! event. Objects the database doesn't know, and leftovers of interrupted
//! writes, are recorded too. Nothing is ever deleted or repaired here: a
//! newer blob next to an older database is exactly what a client needs to
//! attach a file again, and damaged bytes are evidence.

use serde::Serialize;
use sha2::{Digest, Sha256};
use tokio::io::AsyncReadExt;

use crate::db::DbPool;
use crate::errors::AppError;
use crate::services::blobs::BlobStore;
use crate::services::integrity_service;

/// Event type of an object the database doesn't know.
pub const UNKNOWN_BLOB: &str = "unknown_blob";
/// Event type of a blob the database lists but the store doesn't have.
pub const BLOB_MISSING: &str = "blob_missing";
/// Event type of a leftover from an interrupted write.
pub const LEFTOVER: &str = "leftover";

#[derive(Debug, Clone, Default, Serialize, PartialEq, Eq)]
pub struct StoreScan {
    pub blobs_checked: u64,
    pub failures: u64,
    pub unknown: u64,
    pub leftovers: u64,
}

#[derive(sqlx::FromRow)]
struct BlobRow {
    id: String,
    key: String,
    owner_type: String,
    owner_id: String,
    size: i64,
    sha256: String,
}

async fn sha256_of(store: &dyn BlobStore, key: &str) -> std::io::Result<[u8; 32]> {
    let mut reader = store.read(key, 0, None).await?;
    let mut hasher = Sha256::new();
    let mut buf = vec![0u8; 256 * 1024];
    loop {
        let n = reader.read(&mut buf).await?;
        if n == 0 {
            break;
        }
        hasher.update(&buf[..n]);
    }
    Ok(hasher.finalize().into())
}

/// Where an event about `blob_id` points: `<entry>/<version>` for file
/// content (IDs only, never names), `blob:<id>` otherwise.
async fn location(pool: &DbPool, blob_id: &str) -> Result<String, AppError> {
    let used: Option<(String, String)> =
        sqlx::query_as("SELECT entry_id, id FROM e2ee_versions WHERE blob_id = ? LIMIT 1")
            .bind(blob_id)
            .fetch_optional(pool)
            .await?;
    Ok(match used {
        Some((entry, version)) => format!("{entry}/{version}"),
        None => format!("blob:{blob_id}"),
    })
}

/// Scan `store`. `detected_by` is `background_scan` or `admin_scan`.
pub async fn scan(
    pool: &DbPool,
    store: &dyn BlobStore,
    detected_by: &str,
) -> Result<StoreScan, AppError> {
    // A store that isn't there (an unmounted volume) would show every blob
    // as missing: stop instead of recording that.
    if let Err(e) = crate::services::blobs::usable(pool, store).await {
        tracing::error!(error = %e, "Integrity scan: the blob store can't be used; skipped");
        return Err(super::coded(
            rocket::http::Status::ServiceUnavailable,
            "blob_store_unavailable",
            format!("The blob store wasn't scanned: {e}."),
        ));
    }
    let mut out = StoreScan::default();
    let rows = sqlx::query_as::<_, BlobRow>(
        "SELECT id, key, owner_type, owner_id, size, sha256 FROM blobs
         WHERE store = ? AND released_at IS NULL ORDER BY created_at",
    )
    .bind(store.name())
    .fetch_all(pool)
    .await?;
    for BlobRow {
        id,
        key,
        owner_type,
        owner_id,
        size,
        sha256: sha,
    } in &rows
    {
        out.blobs_checked += 1;
        let problem = match store.size(key).await {
            Err(e) => Some((BLOB_MISSING, format!("The blob store can't read it: {e}"))),
            Ok(None) => Some((BLOB_MISSING, "The blob store doesn't have it.".to_string())),
            Ok(Some(n)) if n as i64 != *size => Some((
                "file_truncated",
                format!("It has {n} bytes; {size} were stored."),
            )),
            Ok(Some(_)) => match sha256_of(store, key).await {
                Ok(h) if hex::encode(h) == *sha => None,
                Ok(_) => Some((
                    "checksum_mismatch",
                    "Its SHA-256 doesn't match the one recorded when it was stored.".to_string(),
                )),
                Err(e) => Some((BLOB_MISSING, format!("Reading it failed: {e}"))),
            },
        };
        if let Some((kind, detail)) = problem {
            out.failures += 1;
            let at = location(pool, id).await?;
            tracing::warn!(blob_id = %id, problem = kind, "Integrity scan: blob problem");
            integrity_service::record_event(
                pool,
                owner_type,
                owner_id,
                &at,
                kind,
                Some(&detail),
                detected_by,
            )
            .await?;
        }
    }

    let known: std::collections::HashSet<String> =
        sqlx::query_scalar("SELECT key FROM blobs WHERE store = ?")
            .bind(store.name())
            .fetch_all(pool)
            .await?
            .into_iter()
            .collect();
    let listed = store
        .list()
        .await
        .map_err(|e| AppError::Internal(format!("Listing the blob store failed: {e}")))?;
    for key in listed.iter().filter(|k| !known.contains(*k)) {
        out.unknown += 1;
        integrity_service::record_event(
            pool,
            "blob_store",
            store.name(),
            key,
            UNKNOWN_BLOB,
            Some("The database doesn't know this object. It is kept: it may belong to a newer database, and a client with the keys can attach it again."),
            detected_by,
        )
        .await?;
    }
    let leftovers = store
        .leftovers()
        .await
        .map_err(|e| AppError::Internal(format!("Listing the blob store failed: {e}")))?;
    for path in &leftovers {
        out.leftovers += 1;
        integrity_service::record_event(
            pool,
            "blob_store",
            store.name(),
            path,
            LEFTOVER,
            Some("Part of a write that was interrupted. Nothing refers to it; it is kept until an admin removes it."),
            detected_by,
        )
        .await?;
    }
    Ok(out)
}
