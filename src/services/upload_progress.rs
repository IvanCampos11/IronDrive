//! In-memory progress for chunked uploads that are being encrypted.
//!
//! `chunked/complete` encrypts the staged chunks into the final file, which
//! can take a while for big uploads. While it runs, the browser polls
//! `chunked/progress` to show how far along it is and how long is left.
//! Entries only live for the duration of one `complete` call.

use std::sync::LazyLock;
use std::time::Instant;

use dashmap::DashMap;

struct Entry {
    user_id: String,
    done: u64,
    total: u64,
    started: Instant,
}

static PROGRESS: LazyLock<DashMap<String, Entry>> = LazyLock::new(DashMap::new);

/// Progress of one upload's encryption, as seen by its owner.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Snapshot {
    /// Plaintext bytes encrypted so far.
    pub done: u64,
    /// Plaintext bytes in total.
    pub total: u64,
    /// Milliseconds since encryption started.
    pub elapsed_ms: u64,
}

/// Records progress for one upload; the entry is removed when it's dropped,
/// so a failed or finished `complete` never leaves anything behind.
pub struct Tracker {
    upload_id: String,
}

impl Tracker {
    pub fn add(&self, bytes: u64) {
        if let Some(mut e) = PROGRESS.get_mut(&self.upload_id) {
            e.done = (e.done + bytes).min(e.total);
        }
    }
}

impl Drop for Tracker {
    fn drop(&mut self) {
        PROGRESS.remove(&self.upload_id);
    }
}

pub fn start(upload_id: &str, user_id: &str, total: u64) -> Tracker {
    PROGRESS.insert(
        upload_id.to_string(),
        Entry {
            user_id: user_id.to_string(),
            done: 0,
            total,
            started: Instant::now(),
        },
    );
    Tracker {
        upload_id: upload_id.to_string(),
    }
}

/// Current progress, or `None` if this upload isn't being encrypted right now
/// or belongs to someone else.
pub fn snapshot(upload_id: &str, user_id: &str) -> Option<Snapshot> {
    let e = PROGRESS.get(upload_id)?;
    if e.user_id != user_id {
        return None;
    }
    Some(Snapshot {
        done: e.done,
        total: e.total,
        elapsed_ms: e.started.elapsed().as_millis() as u64,
    })
}

/// JSON body for the `chunked/progress` routes. `active` is false before
/// encryption starts and after it finishes; clients keep polling until their
/// `chunked/complete` request returns.
pub fn progress_json(upload_id: &str, user_id: &str) -> serde_json::Value {
    match snapshot(upload_id, user_id) {
        Some(s) => serde_json::json!({
            "active": true,
            "done_bytes": s.done,
            "total_bytes": s.total,
            "elapsed_ms": s.elapsed_ms,
        }),
        None => serde_json::json!({ "active": false }),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn tracks_progress_for_the_owner_only_and_cleans_up() {
        let t = start("up-progress-1", "alice", 100);
        t.add(30);
        t.add(30);
        let s = snapshot("up-progress-1", "alice").unwrap();
        assert_eq!((s.done, s.total), (60, 100));
        assert!(snapshot("up-progress-1", "bob").is_none());
        t.add(1_000);
        assert_eq!(snapshot("up-progress-1", "alice").unwrap().done, 100);
        drop(t);
        assert!(snapshot("up-progress-1", "alice").is_none());
    }

    #[test]
    fn unknown_upload_has_no_progress() {
        assert!(snapshot("up-progress-missing", "alice").is_none());
    }
}
