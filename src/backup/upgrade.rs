//! Backups before schema upgrades.
//!
//! When a new IronDrive version finds migrations the database hasn't had
//! yet, it first writes a plain copy of the database to
//! `<backup dir>/pre-upgrade-<from>-to-<to>-<timestamp>.db` (`<from>` and
//! `<to>` are migration numbers). Rolling back is then: stop the server, put
//! that file back as `irondrive.db`, run the previous image. The newest
//! [`KEEP`] are kept.
//!
//! The copy is unencrypted, like `irondrive.db` itself, and sits next to it.
//! If it can't be written, nothing is migrated and startup stops.
//! `IRONDRIVE_SKIP_UPGRADE_BACKUP=true` skips it (take your own copy first).

use std::path::PathBuf;

use chrono::Utc;

use super::{create_private_dir, prune, snapshot_to, BackupConfig, BackupError};
use crate::db::DbPool;

pub const KEEP: usize = 5;
pub const SKIP_ENV: &str = "IRONDRIVE_SKIP_UPGRADE_BACKUP";
const PREFIX: &str = "pre-upgrade-";
const SUFFIX: &str = ".db";

/// Back the database up if migrations are about to change it. Returns the
/// backup's path, or `None` if no backup was needed (or it was skipped).
pub async fn backup_before_migrations(
    pool: &DbPool,
    config: &BackupConfig,
) -> Result<Option<PathBuf>, BackupError> {
    let Some(pending) = crate::db::pending_migrations(pool).await? else {
        return Ok(None);
    };
    let Some(newest) = pending.last() else {
        return Ok(None);
    };
    if skip_requested() {
        tracing::warn!(
            pending = pending.len(),
            "{SKIP_ENV} is set: migrating without a pre-upgrade backup"
        );
        return Ok(None);
    }

    let applied: Option<String> = sqlx::query_scalar("SELECT MAX(filename) FROM _migrations")
        .fetch_one(pool)
        .await?;
    let from = migration_number(applied.as_deref().unwrap_or("0"));
    let to = migration_number(newest);
    let name = format!(
        "{PREFIX}{from}-to-{to}-{}{SUFFIX}",
        Utc::now().format("%Y%m%d-%H%M%S")
    );

    create_private_dir(&config.dir).await?;
    let path = config.dir.join(name);
    snapshot_to(pool, &path).await?;
    if let Err(e) = prune(&config.dir, PREFIX, SUFFIX, KEEP).await {
        tracing::warn!(error = %e, "Could not remove old pre-upgrade backups");
    }
    tracing::info!(
        backup = %path.display(),
        pending = pending.len(),
        "Database backed up before applying migrations"
    );
    Ok(Some(path))
}

fn skip_requested() -> bool {
    std::env::var(SKIP_ENV)
        .map(|v| matches!(v.trim().to_ascii_lowercase().as_str(), "1" | "true" | "yes"))
        .unwrap_or(false)
}

/// `"012_create_user_keys.sql"` → `"012"`.
fn migration_number(filename: &str) -> &str {
    filename.split(['_', '.']).next().unwrap_or(filename)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::backup::tests::test_app_config;

    #[test]
    fn migration_numbers() {
        assert_eq!(migration_number("012_create_user_keys.sql"), "012");
        assert_eq!(migration_number("0"), "0");
    }

    #[tokio::test]
    async fn backs_up_only_when_migrations_are_pending() {
        let tmp = tempfile::tempdir().unwrap();
        let app = test_app_config(tmp.path().to_str().unwrap());
        tokio::fs::create_dir_all(&app.db_dir).await.unwrap();
        let config = BackupConfig {
            dir: tmp.path().join("backups"),
            keep: 7,
            passphrase: None,
        };
        let pool = crate::db::init_pool(&app.db_url()).await.unwrap();

        // Fresh database: nothing to back up.
        assert_eq!(
            backup_before_migrations(&pool, &config).await.unwrap(),
            None
        );
        crate::db::run_migrations(&pool).await.unwrap();
        // Up to date: nothing to back up.
        assert_eq!(
            backup_before_migrations(&pool, &config).await.unwrap(),
            None
        );

        // Pretend the newest migration is new to this database.
        let newest: String = sqlx::query_scalar("SELECT MAX(filename) FROM _migrations")
            .fetch_one(&pool)
            .await
            .unwrap();
        sqlx::query("DELETE FROM _migrations WHERE filename = ?")
            .bind(&newest)
            .execute(&pool)
            .await
            .unwrap();
        let path = backup_before_migrations(&pool, &config)
            .await
            .unwrap()
            .expect("a backup");
        let name = path.file_name().unwrap().to_string_lossy().into_owned();
        assert!(name.starts_with(PREFIX), "{name}");
        assert!(
            name.contains(&format!("-to-{}-", migration_number(&newest))),
            "{name}"
        );
        crate::backup::integrity_check(&path).await.unwrap();
    }
}
