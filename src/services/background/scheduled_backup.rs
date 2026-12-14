use std::time::Duration;

use chrono::Utc;
use sqlx::SqlitePool;

use crate::backup::{self, schedule, BackupConfig};
use crate::config::AppConfig;

/// Let the server finish starting before a due backup runs.
const STARTUP_DELAY: Duration = Duration::from_secs(120);
/// Re-read the last backup at least this often, so a manual backup moves the
/// schedule and a changed clock is noticed.
const MAX_SLEEP: Duration = Duration::from_secs(3600);
/// Never start backups closer together than this, even if the result can't
/// be recorded.
const MIN_GAP: Duration = Duration::from_secs(600);

/// Background worker loop: takes a backup every
/// `IRONDRIVE_BACKUP_INTERVAL_HOURS`, recorded like "Back up now".
pub async fn scheduled_backup_loop(pool: SqlitePool, app: AppConfig, backups: BackupConfig) {
    if backups.interval_hours == 0 {
        tracing::info!("Scheduled backups: off (IRONDRIVE_BACKUP_INTERVAL_HOURS=0)");
        return;
    }
    tracing::info!(
        interval_hours = backups.interval_hours,
        offsite = backups.s3.as_ref().map(|s| s.describe()),
        "Scheduled backups: worker started"
    );

    tokio::time::sleep(STARTUP_DELAY).await;
    loop {
        let last = backup::last_status(&pool).await;
        let wait = schedule::next_backup_in(backups.interval_hours, last.as_ref(), Utc::now())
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
