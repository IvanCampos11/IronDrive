use std::time::Duration;

use sqlx::SqlitePool;

use crate::config::AppConfig;
use crate::services::integrity_service;
use crate::services::unlock_state::UnlockState;

/// Background worker loop: periodically scans all libraries and spaces.
pub async fn integrity_scan_loop(pool: SqlitePool, config: AppConfig, unlock_state: UnlockState) {
    if !config.integrity_scan_enabled {
        tracing::info!("Integrity scan: disabled via config, worker exiting");
        return;
    }

    let interval = Duration::from_secs(config.integrity_scan_interval_hours * 3600);
    tracing::info!(
        interval_hours = config.integrity_scan_interval_hours,
        "Integrity scan: worker started"
    );

    loop {
        tokio::time::sleep(interval).await;
        integrity_service::scan_everything(&pool, &config, &unlock_state).await;
        let blobs = crate::services::blobs::Blobs::local(&config);
        match crate::services::e2ee::scan::scan(&pool, blobs.store(), "background_scan").await {
            Ok(r) if r.failures > 0 || r.unknown > 0 || r.leftovers > 0 => tracing::warn!(
                failures = r.failures,
                unknown = r.unknown,
                leftovers = r.leftovers,
                "Integrity scan: blob store problems recorded"
            ),
            Ok(_) => {}
            Err(e) => tracing::error!(error = %e, "Integrity scan: blob store scan failed"),
        }
    }
}
