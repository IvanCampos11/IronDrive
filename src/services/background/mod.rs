mod change_feed_cleanup;
mod chunk_cleanup;
pub mod e2ee_upkeep;
mod integrity_scan;
mod scheduled_backup;
mod session_cleanup;
mod trash_cleanup;

use sqlx::SqlitePool;

use crate::backup::BackupConfig;
use crate::config::AppConfig;
use crate::services::unlock_state::UnlockState;

/// Spawns background worker loops on the Tokio runtime.
///
/// Each worker runs in its own `tokio::spawn` task and loops forever.
pub struct BackgroundRunner;

impl BackgroundRunner {
    /// Launch all background workers. Called from the `on_liftoff` fairing
    /// after Rocket has bound the port and all managed state is available.
    ///
    /// `unlock_state` is cloned from Rocket managed state — because
    /// `UnlockState` uses `Arc<DashMap>` internally, the clone shares
    /// the same live key store as the request handlers.
    pub fn start(
        pool: SqlitePool,
        config: AppConfig,
        backups: BackupConfig,
        unlock_state: UnlockState,
    ) {
        tokio::spawn(session_cleanup::session_cleanup_loop(
            pool.clone(),
            unlock_state.clone(),
        ));

        tokio::spawn(integrity_scan::integrity_scan_loop(
            pool.clone(),
            config.clone(),
            unlock_state.clone(),
        ));

        tokio::spawn(chunk_cleanup::chunk_cleanup_loop(
            pool.clone(),
            config.clone(),
        ));

        tokio::spawn(scheduled_backup::scheduled_backup_loop(
            pool.clone(),
            config.clone(),
            backups,
        ));

        tokio::spawn(change_feed_cleanup::change_feed_cleanup_loop(pool.clone()));

        tokio::spawn(e2ee_upkeep::e2ee_upkeep_loop(pool.clone(), config.clone()));

        tokio::spawn(trash_cleanup::trash_cleanup_loop(
            pool,
            config,
            unlock_state,
        ));

        tracing::info!("BackgroundRunner: all workers launched");
    }
}
