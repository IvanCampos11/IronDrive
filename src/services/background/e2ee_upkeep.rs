//! Upkeep for end-to-end encrypted files (storage-safety §6, e2ee.md §14):
//! release uploads that expired, purge the trash and set-aside versions
//! after the retention period, delete released blobs after their grace
//! period, and write keyring objects that are behind.
//!
//! Everything here deletes only what the database released. If the blob
//! store doesn't carry this server's marker (an unmounted volume, a wrong
//! path), the run stops before touching anything.

use std::time::Duration;

use sqlx::SqlitePool;

use crate::config::AppConfig;
use crate::services::blobs::{self, gc, BlobStore, Blobs};
use crate::services::e2ee::{entries, keyring, uploads, versions};

const INTERVAL: Duration = Duration::from_secs(900);

pub async fn e2ee_upkeep_loop(pool: SqlitePool, config: AppConfig) {
    let blobs = Blobs::local(&config);
    tracing::info!("E2EE upkeep: worker started (interval: 15m)");
    loop {
        tokio::time::sleep(INTERVAL).await;
        run_once(&pool, &config, blobs.store()).await;
    }
}

/// One round of upkeep.
pub async fn run_once(pool: &SqlitePool, config: &AppConfig, store: &dyn BlobStore) {
    match (blobs::instance_id(pool).await, store.marker().await) {
        (Ok(id), Ok(Some(found))) if id == found => {}
        (Ok(_), Ok(None)) => {
            let known: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM blobs")
                .fetch_one(pool)
                .await
                .unwrap_or(1);
            if known > 0 {
                tracing::error!("E2EE upkeep: the blob store has no marker; skipped");
                return;
            }
        }
        _ => {
            tracing::error!(
                "E2EE upkeep: the blob store isn't this server's or can't be read; skipped"
            );
            return;
        }
    }
    match uploads::release_expired(pool, config).await {
        Ok(0) => {}
        Ok(n) => tracing::info!(released = n, "E2EE upkeep: released expired uploads"),
        Err(e) => tracing::error!(error = %e, "E2EE upkeep: releasing uploads failed"),
    }
    if config.trash_retention_days > 0 {
        match entries::purge_expired(pool, config.trash_retention_days).await {
            Ok(0) => {}
            Ok(n) => tracing::info!(removed = n, "E2EE upkeep: purged the trash"),
            Err(e) => tracing::error!(error = %e, "E2EE upkeep: purging the trash failed"),
        }
        match versions::purge_dismissed(pool, config.trash_retention_days).await {
            Ok(0) => {}
            Ok(n) => tracing::info!(removed = n, "E2EE upkeep: purged set-aside versions"),
            Err(e) => tracing::error!(error = %e, "E2EE upkeep: purging versions failed"),
        }
    }
    match gc::collect(pool, store, gc::GRACE_DAYS).await {
        Ok(c) if c.deleted > 0 || c.kept > 0 => {
            tracing::info!(
                deleted = c.deleted,
                kept = c.kept,
                "E2EE upkeep: blob collection"
            )
        }
        Ok(_) => {}
        Err(e) => tracing::error!(error = %e, "E2EE upkeep: blob collection stopped"),
    }
    if let Err(e) = keyring::sweep(pool, store).await {
        tracing::error!(error = %e, "E2EE upkeep: keyring sweep failed");
    }
}
