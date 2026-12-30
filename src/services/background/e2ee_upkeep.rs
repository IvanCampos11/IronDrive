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
use crate::services::job_status;

const INTERVAL: Duration = Duration::from_secs(900);

pub async fn e2ee_upkeep_loop(pool: SqlitePool, config: AppConfig) {
    let blobs = Blobs::local(&config);
    tracing::info!("E2EE upkeep: worker started (interval: 15m)");
    loop {
        tokio::time::sleep(INTERVAL).await;
        let ok = run_once(&pool, &config, blobs.store()).await;
        let detail = if ok {
            "Completed"
        } else {
            "See the server log"
        };
        job_status::record(&pool, job_status::E2EE_UPKEEP, ok, detail).await;
    }
}

/// Log a failed step. Returns `false`, the step's outcome.
fn failed(step: &str, error: &dyn std::fmt::Display) -> bool {
    tracing::error!(error = %error, "E2EE upkeep: {step}");
    false
}

/// One round of upkeep. `false` if any step failed.
pub async fn run_once(pool: &SqlitePool, config: &AppConfig, store: &dyn BlobStore) -> bool {
    if let Err(e) = blobs::usable(pool, store).await {
        return failed("skipped, the blob store can't be used", &e);
    }
    let mut ok = true;
    match uploads::release_expired(pool, config).await {
        Ok(0) => {}
        Ok(n) => tracing::info!(released = n, "E2EE upkeep: released expired uploads"),
        Err(e) => ok = failed("releasing uploads failed", &e),
    }
    if config.trash_retention_days > 0 {
        match entries::purge_expired(pool, config.trash_retention_days).await {
            Ok(0) => {}
            Ok(n) => tracing::info!(removed = n, "E2EE upkeep: purged the trash"),
            Err(e) => ok = failed("purging the trash failed", &e),
        }
        match versions::purge_dismissed(pool, config.trash_retention_days).await {
            Ok(0) => {}
            Ok(n) => tracing::info!(removed = n, "E2EE upkeep: purged set-aside versions"),
            Err(e) => ok = failed("purging versions failed", &e),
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
        Err(e) => ok = failed("blob collection stopped", &e),
    }
    if let Err(e) = keyring::sweep(pool, store).await {
        ok = failed("keyring sweep failed", &e);
    }
    ok
}
