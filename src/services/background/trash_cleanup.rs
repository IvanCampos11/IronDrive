use std::time::Duration;

use sqlx::SqlitePool;

use crate::config::AppConfig;
use crate::services::unlock_state::UnlockState;
use crate::services::{deleted_spaces, job_status, trash_service};

/// How often to look for trash items past the retention period.
const CLEANUP_INTERVAL: Duration = Duration::from_secs(3600);

/// Background worker loop: permanently deletes trash items and deleted spaces
/// older than `trash_retention_days`.
pub async fn trash_cleanup_loop(pool: SqlitePool, config: AppConfig, unlock: UnlockState) {
    if config.trash_retention_days == 0 {
        tracing::info!("Trash cleanup: disabled (items are kept until the trash is emptied)");
        return;
    }
    tracing::info!(
        retention_days = config.trash_retention_days,
        "Trash cleanup: worker started (interval: 1h)"
    );

    loop {
        let mut ok = true;
        match trash_service::purge_expired(&pool, &config, config.trash_retention_days).await {
            Ok(0) => {}
            Ok(count) => tracing::info!(removed = count, "Trash cleanup: removed expired items"),
            Err(e) => {
                ok = false;
                tracing::error!(error = %e, "Trash cleanup: failed");
            }
        }
        match deleted_spaces::purge_expired(&pool, &config, &unlock, config.trash_retention_days)
            .await
        {
            Ok(0) => {}
            Ok(count) => tracing::info!(removed = count, "Trash cleanup: removed deleted spaces"),
            Err(e) => {
                ok = false;
                tracing::error!(error = %e, "Trash cleanup: deleted spaces failed");
            }
        }
        let detail = if ok {
            "Completed"
        } else {
            "See the server log"
        };
        job_status::record(&pool, job_status::TRASH_CLEANUP, ok, detail).await;
        tokio::time::sleep(CLEANUP_INTERVAL).await;
    }
}
