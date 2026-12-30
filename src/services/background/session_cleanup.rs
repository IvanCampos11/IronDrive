use std::time::Duration;

use sqlx::SqlitePool;

use crate::models::session::Session;
use crate::services::unlock_state::UnlockState;
use crate::services::{devices, job_status, key_service};

/// How often to prune expired sessions and lock accounts left without one.
/// Short, because an expired session's keys stay in memory until this runs.
const CLEANUP_INTERVAL: Duration = Duration::from_secs(300); // 5 minutes

/// Background worker loop: periodically removes expired sessions, then locks
/// the keys of accounts that no longer have a live session.
pub async fn session_cleanup_loop(pool: SqlitePool, unlock_state: UnlockState) {
    tracing::info!("Session cleanup: worker started (interval: 5m)");

    loop {
        tokio::time::sleep(CLEANUP_INTERVAL).await;

        let mut ok = true;
        match Session::delete_expired(&pool).await {
            Ok(count) => {
                if count > 0 {
                    tracing::info!(removed = count, "Session cleanup: pruned expired sessions");
                }
            }
            Err(e) => {
                ok = false;
                tracing::error!(error = %e, "Session cleanup: failed to prune sessions");
            }
        }

        if let Err(e) = devices::prune_revoked(&pool).await {
            ok = false;
            tracing::error!(error = %e, "Session cleanup: failed to prune revoked device tokens");
        }

        if let Err(e) = crate::services::e2ee::pairing::prune(&pool).await {
            ok = false;
            tracing::error!(error = %e, "Session cleanup: failed to prune unapproved devices");
        }

        if let Err(e) = key_service::lock_users_without_sessions(&pool, &unlock_state).await {
            ok = false;
            tracing::error!(error = %e, "Session cleanup: failed to lock idle accounts");
        }

        let detail = if ok {
            "Completed"
        } else {
            "See the server log"
        };
        job_status::record(&pool, job_status::SESSION_CLEANUP, ok, detail).await;
    }
}
