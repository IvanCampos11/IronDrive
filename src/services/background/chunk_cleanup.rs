use std::time::Duration;

use sqlx::SqlitePool;

use crate::config::AppConfig;
use crate::services::{chunk_service, job_status};

/// How often to clean up expired chunked uploads.
const CLEANUP_INTERVAL: Duration = Duration::from_secs(1800); // 30 minutes

/// Background worker loop: periodically removes expired chunked upload sessions.
pub async fn chunk_cleanup_loop(pool: SqlitePool, config: AppConfig) {
    tracing::info!("Chunk cleanup: worker started (interval: 30m)");

    loop {
        tokio::time::sleep(CLEANUP_INTERVAL).await;

        let result = chunk_service::cleanup_expired_uploads(&pool, &config).await;
        let (ok, detail) = match &result {
            Ok(count) => (true, format!("{count} expired uploads removed")),
            Err(_) => (false, "See the server log".to_string()),
        };
        job_status::record(&pool, job_status::CHUNK_CLEANUP, ok, detail).await;
        match result {
            Ok(count) => {
                if count > 0 {
                    tracing::info!(removed = count, "Chunk cleanup: removed expired uploads");
                }
            }
            Err(e) => {
                tracing::error!(error = %e, "Chunk cleanup: failed to clean up uploads");
            }
        }
    }
}
