use std::time::Duration;

use sqlx::SqlitePool;

use crate::services::{changes, job_status};

/// How often to prune the change log.
const CLEANUP_INTERVAL: Duration = Duration::from_secs(6 * 3600);

/// Background worker loop: drops change-feed rows older than
/// `changes::RETENTION_DAYS`. Clients with an older cursor get
/// `cursor_expired` and list everything again.
pub async fn change_feed_cleanup_loop(pool: SqlitePool) {
    tracing::info!(
        retention_days = changes::RETENTION_DAYS,
        "Change feed cleanup: worker started (interval: 6h)"
    );
    loop {
        let result = changes::prune(&pool, changes::RETENTION_DAYS).await;
        let detail = match &result {
            Ok(count) => format!("{count} old entries removed"),
            Err(_) => "See the server log".to_string(),
        };
        job_status::record(
            &pool,
            job_status::CHANGE_FEED_CLEANUP,
            result.is_ok(),
            detail,
        )
        .await;
        match result {
            Ok(0) => {}
            Ok(count) => tracing::info!(removed = count, "Change feed cleanup: pruned old rows"),
            Err(e) => tracing::error!(error = %e, "Change feed cleanup: failed"),
        }
        tokio::time::sleep(CLEANUP_INTERVAL).await;
    }
}
