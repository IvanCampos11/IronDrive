//! When scheduled backups run.
//!
//! The schedule follows the last recorded backup, whoever started it: a
//! backup from the admin page or `irondrive backup` pushes the next
//! scheduled one back by a full interval. A failed backup is retried after
//! [`RETRY_AFTER_FAILURE`] (or the interval, if that is shorter).

use std::time::Duration;

use chrono::{DateTime, Utc};

use super::BackupStatus;

/// Wait before retrying a failed backup.
pub const RETRY_AFTER_FAILURE: Duration = Duration::from_secs(3600);

/// How long to wait from `now` until the next scheduled backup. `None` when
/// scheduled backups are off (`interval_hours == 0`); zero when one is due.
pub fn next_backup_in(
    interval_hours: u64,
    last: Option<&BackupStatus>,
    now: DateTime<Utc>,
) -> Option<Duration> {
    if interval_hours == 0 {
        return None;
    }
    let interval = Duration::from_secs(interval_hours.saturating_mul(3600));
    let Some(last) = last else {
        return Some(Duration::ZERO);
    };
    let period = if last.ok {
        interval
    } else {
        interval.min(RETRY_AFTER_FAILURE)
    };
    // A last backup "in the future" (clock moved back) waits one period at most.
    let since = (now - last.at).to_std().unwrap_or(Duration::ZERO);
    Some(period.saturating_sub(since))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn at(s: &str) -> DateTime<Utc> {
        DateTime::parse_from_rfc3339(s).unwrap().with_timezone(&Utc)
    }

    fn status(time: &str, ok: bool) -> BackupStatus {
        BackupStatus {
            at: at(time),
            ok,
            detail: String::new(),
            size_bytes: None,
            offsite: None,
        }
    }

    const HOUR: Duration = Duration::from_secs(3600);

    #[test]
    fn off_when_interval_is_zero() {
        let now = at("2026-12-01T12:00:00Z");
        assert_eq!(next_backup_in(0, None, now), None);
        assert_eq!(
            next_backup_in(0, Some(&status("2020-01-01T00:00:00Z", true)), now),
            None
        );
    }

    #[test]
    fn first_backup_is_due_immediately() {
        assert_eq!(
            next_backup_in(24, None, at("2026-12-01T12:00:00Z")),
            Some(Duration::ZERO)
        );
    }

    #[test]
    fn waits_for_the_rest_of_the_interval_after_a_success() {
        let last = status("2026-12-01T00:00:00Z", true);
        assert_eq!(
            next_backup_in(24, Some(&last), at("2026-12-01T06:00:00Z")),
            Some(18 * HOUR)
        );
        assert_eq!(
            next_backup_in(24, Some(&last), at("2026-12-02T00:00:00Z")),
            Some(Duration::ZERO)
        );
        assert_eq!(
            next_backup_in(24, Some(&last), at("2026-12-09T00:00:00Z")),
            Some(Duration::ZERO),
            "overdue (server was down) runs now"
        );
    }

    #[test]
    fn retries_a_failure_sooner() {
        let last = status("2026-12-01T00:00:00Z", false);
        assert_eq!(
            next_backup_in(24, Some(&last), at("2026-12-01T00:20:00Z")),
            Some(Duration::from_secs(40 * 60))
        );
        assert_eq!(
            next_backup_in(24, Some(&last), at("2026-12-01T01:00:00Z")),
            Some(Duration::ZERO)
        );
        // Never later than the interval itself.
        let short = status("2026-12-01T00:00:00Z", false);
        assert_eq!(
            next_backup_in(1, Some(&short), at("2026-12-01T00:30:00Z")),
            Some(Duration::from_secs(30 * 60))
        );
    }

    #[test]
    fn a_timestamp_in_the_future_waits_one_interval_at_most() {
        let last = status("2026-12-05T00:00:00Z", true);
        assert_eq!(
            next_backup_in(6, Some(&last), at("2026-12-01T00:00:00Z")),
            Some(6 * HOUR)
        );
    }
}
