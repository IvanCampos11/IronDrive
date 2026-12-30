use std::time::Duration;

use chrono::Utc;
use sqlx::SqlitePool;

use crate::backup::{self, schedule, BackupConfig};
use crate::config::AppConfig;

/// Let the server finish starting before a due backup runs.
const STARTUP_DELAY: Duration = Duration::from_secs(120);
/// Re-read the settings and the last backup at least this often, so a saved
/// change applies, a manual backup moves the schedule and a changed clock is
/// noticed.
const MAX_SLEEP: Duration = Duration::from_secs(60);
/// Never start backups closer together than this, even if the result can't
/// be recorded.
const MIN_GAP: Duration = Duration::from_secs(600);

/// Background worker loop: takes a backup every so many hours (the saved
/// interval, or `IRONDRIVE_BACKUP_INTERVAL_HOURS`), recorded like "Back up
/// now".
pub async fn scheduled_backup_loop(pool: SqlitePool, app: AppConfig, backups: BackupConfig) {
    tokio::time::sleep(STARTUP_DELAY).await;
    let mut announced = None;
    loop {
        let now = backup::settings::effective(&pool, &app, &backups)
            .await
            .config;
        let current = (now.interval_hours, now.s3.as_ref().map(|s| s.describe()));
        if announced.as_ref() != Some(&current) {
            tracing::info!(
                interval_hours = current.0,
                offsite = current.1,
                "Scheduled backups (0 hours is off)"
            );
            announced = Some(current);
        }
        let last = backup::last_status(&pool).await;
        // `None`: switched off.
        let wait = schedule::next_backup_in(now.interval_hours, last.as_ref(), Utc::now())
            .unwrap_or(MAX_SLEEP);
        if !wait.is_zero() {
            tokio::time::sleep(wait.min(MAX_SLEEP)).await;
            continue;
        }
        // `run` logs and records the outcome.
        if let Err(backup::BackupError::AlreadyRunning) = backup::run(&pool, &app, &backups).await {
            tracing::info!("Scheduled backups: another backup is running, trying later");
        }
        tokio::time::sleep(MIN_GAP).await;
    }
}
