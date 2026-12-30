//! When each background job last ran and how it went, for the admin overview.
//!
//! Kept in `server_config` under `job.<name>`, so a restart doesn't lose the
//! result of a job that runs once a week. Details are counts and short
//! phrases only; errors stay in the server log.

use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};

use crate::db::DbPool;
use crate::services::settings;

pub const SESSION_CLEANUP: &str = "session_cleanup";
pub const CHUNK_CLEANUP: &str = "chunk_cleanup";
pub const TRASH_CLEANUP: &str = "trash_cleanup";
pub const CHANGE_FEED_CLEANUP: &str = "change_feed_cleanup";
pub const E2EE_UPKEEP: &str = "e2ee_upkeep";
pub const INTEGRITY_SCAN: &str = "integrity_scan";

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct JobRun {
    pub at: DateTime<Utc>,
    pub ok: bool,
    pub detail: String,
}

/// Note that `job` has just finished. Best effort: a failure to record it is
/// logged and never stops the job.
pub async fn record(pool: &DbPool, job: &str, ok: bool, detail: impl Into<String>) {
    let run = JobRun {
        at: Utc::now(),
        ok,
        detail: detail.into(),
    };
    let result = match serde_json::to_vec(&run) {
        Ok(value) => settings::write(pool, &format!("job.{job}"), &value)
            .await
            .map_err(|e| e.to_string()),
        Err(e) => Err(e.to_string()),
    };
    if let Err(e) = result {
        tracing::warn!(job, error = %e, "Couldn't record a background job's run");
    }
}

pub async fn last(pool: &DbPool, job: &str) -> Option<JobRun> {
    let bytes = settings::read(pool, &format!("job.{job}")).await.ok()??;
    serde_json::from_slice(&bytes).ok()
}

/// Whether a job that runs every `interval_secs` has missed a run. The slack
/// keeps short intervals from flickering after a restart.
pub fn overdue(run: &JobRun, interval_secs: u64, now: DateTime<Utc>) -> bool {
    let allowed = interval_secs.saturating_mul(2).saturating_add(600);
    u64::try_from((now - run.at).num_seconds()).is_ok_and(|age| age > allowed)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn overdue_after_two_missed_intervals() {
        let now = Utc::now();
        let run = |secs_ago| JobRun {
            at: now - chrono::Duration::seconds(secs_ago),
            ok: true,
            detail: String::new(),
        };
        assert!(!overdue(&run(0), 300, now));
        assert!(!overdue(&run(1200), 300, now));
        assert!(overdue(&run(1201), 300, now));
        // A clock set back isn't a missed run.
        assert!(!overdue(&run(-100), 300, now));
    }
}
