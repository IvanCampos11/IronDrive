//! Releasing blobs and deleting released ones (storage-safety §6, rules 2
//! and 3).
//!
//! A blob is released only when nothing references it: no file version, no
//! open upload session, no keyring row. Garbage collection deletes a
//! released blob only after the grace period, and checks the same thing
//! again in the transaction that deletes it, which holds the write lock while
//! the object is removed, so nothing can start referencing it meanwhile.
//! A clock that's behind the newest release time stops collection instead of
//! deleting early (storage-safety §3.7).

use sqlx::SqliteConnection;

use super::BlobStore;
use crate::db::DbPool;
use crate::errors::AppError;

/// Days a released blob is kept before it's deleted.
pub const GRACE_DAYS: i64 = 7;

/// SQL that holds when nothing references the blob `blobs.id`.
pub const UNREFERENCED: &str =
    "NOT EXISTS (SELECT 1 FROM e2ee_versions v WHERE v.blob_id = blobs.id)
     AND NOT EXISTS (SELECT 1 FROM e2ee_uploads u WHERE u.blob_id = blobs.id)
     AND NOT EXISTS (SELECT 1 FROM e2ee_keyrings k WHERE k.blob_id = blobs.id)";

/// Release `blob_id` if nothing references it any more. Returns whether it
/// was released (a blob still in use, e.g. by a copy, stays).
pub async fn release_in(
    conn: &mut SqliteConnection,
    blob_id: &str,
    reason: &str,
) -> Result<bool, AppError> {
    let done = sqlx::query(sqlx::AssertSqlSafe(format!(
        "UPDATE blobs SET released_at = strftime('%Y-%m-%dT%H:%M:%SZ', 'now'), release_reason = ?
         WHERE id = ? AND released_at IS NULL AND {UNREFERENCED}"
    )))
    .bind(reason)
    .bind(blob_id)
    .execute(&mut *conn)
    .await?;
    Ok(done.rows_affected() == 1)
}

/// What a collection run did.
#[derive(Debug, Default, PartialEq, Eq)]
pub struct Collected {
    pub deleted: u64,
    /// Released blobs that turned out to be referenced: put back, not
    /// deleted.
    pub kept: u64,
}

/// Delete blobs released more than `grace_days` ago. Stops at the first
/// store error (an unreachable store is never "cleaned up").
pub async fn collect(
    pool: &DbPool,
    store: &dyn BlobStore,
    grace_days: i64,
) -> Result<Collected, AppError> {
    let ahead: i64 = sqlx::query_scalar(
        "SELECT COUNT(*) FROM blobs
         WHERE released_at > strftime('%Y-%m-%dT%H:%M:%SZ', 'now', '+1 hour')",
    )
    .fetch_one(pool)
    .await?;
    if ahead > 0 {
        tracing::error!(
            blobs = ahead,
            "Blob collection: blobs were released in the future; the clock looks wrong, nothing is deleted"
        );
        return Ok(Collected::default());
    }
    let due: Vec<(String, String)> = sqlx::query_as(
        "SELECT id, key FROM blobs
         WHERE store = ? AND released_at IS NOT NULL
           AND released_at <= strftime('%Y-%m-%dT%H:%M:%SZ', 'now', ?)
         ORDER BY released_at LIMIT 500",
    )
    .bind(store.name())
    .bind(format!("-{grace_days} days"))
    .fetch_all(pool)
    .await?;

    let mut out = Collected::default();
    for (id, key) in due {
        let mut tx = pool.begin().await?;
        // The first statement takes the write lock; the reference check
        // runs under it.
        let free = sqlx::query(sqlx::AssertSqlSafe(format!(
            "UPDATE blobs SET release_reason = release_reason
             WHERE id = ? AND released_at IS NOT NULL AND {UNREFERENCED}"
        )))
        .bind(&id)
        .execute(&mut *tx)
        .await?;
        if free.rows_affected() != 1 {
            sqlx::query("UPDATE blobs SET released_at = NULL, release_reason = NULL WHERE id = ?")
                .bind(&id)
                .execute(&mut *tx)
                .await?;
            tx.commit().await?;
            tracing::warn!(blob_id = %id, "Blob collection: a released blob is still referenced; kept");
            out.kept += 1;
            continue;
        }
        store
            .delete(&key)
            .await
            .map_err(|e| AppError::Internal(format!("Blob store delete failed: {e}")))?;
        sqlx::query("DELETE FROM blobs WHERE id = ?")
            .bind(&id)
            .execute(&mut *tx)
            .await?;
        tx.commit().await?;
        out.deleted += 1;
    }
    Ok(out)
}
