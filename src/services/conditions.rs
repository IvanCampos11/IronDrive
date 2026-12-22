//! Conditional writes (#99): `If-Match` / `If-None-Match` and a lock per
//! path so the check and the write happen as one step.
//!
//! Etags come from `fingerprints`. A write whose condition doesn't hold is
//! refused with `412 precondition_failed`; for uploads the content is kept
//! as a conflict copy instead (see `replaced_files::replacing_if`).

use std::collections::HashMap;
use std::future::Future;
use std::sync::{Arc, LazyLock, Mutex, Weak};

use tokio::sync::OwnedMutexGuard;

use crate::config::AppConfig;
use crate::db::DbPool;
use crate::errors::{AppError, PreconditionDetails};
use crate::services::entry_ids::normalize;
use crate::services::fingerprints;
use crate::services::fs_service::TargetKind;

/// Etags in an `If-Match` or `If-None-Match` header.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Tags {
    /// `*`: any current entry.
    Any,
    List(Vec<String>),
}

impl Tags {
    /// Parse a header value: `*`, or a comma-separated list of etags, quoted
    /// or not. Weak etags (`W/"…"`) compare like strong ones (all etags are
    /// strong). `None` for an empty value.
    pub fn parse(value: &str) -> Option<Tags> {
        let value = value.trim();
        if value.is_empty() {
            return None;
        }
        if value == "*" {
            return Some(Tags::Any);
        }
        let tags: Vec<String> = value
            .split(',')
            .map(|t| {
                let t = t.trim();
                let t = t.strip_prefix("W/").unwrap_or(t);
                t.trim_matches('"').to_string()
            })
            .filter(|t| !t.is_empty())
            .collect();
        (!tags.is_empty()).then_some(Tags::List(tags))
    }

    fn matches(&self, etag: &str) -> bool {
        match self {
            Tags::Any => true,
            Tags::List(tags) => tags.iter().any(|t| t == etag),
        }
    }
}

/// The conditions a write was sent with.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Precondition {
    pub if_match: Option<Tags>,
    pub if_none_match: Option<Tags>,
}

impl Precondition {
    /// No conditions: the write always goes ahead.
    pub fn none() -> Self {
        Self::default()
    }

    pub fn is_empty(&self) -> bool {
        self.if_match.is_none() && self.if_none_match.is_none()
    }

    /// Whether the write may go ahead, given the entry's current etag
    /// (`None` when nothing is at the path).
    pub fn allows(&self, current: Option<&str>) -> bool {
        if let Some(tags) = &self.if_match {
            match current {
                Some(etag) if tags.matches(etag) => {}
                _ => return false,
            }
        }
        if let (Some(tags), Some(etag)) = (&self.if_none_match, current) {
            if tags.matches(etag) {
                return false;
            }
        }
        true
    }
}

type Locks = Mutex<HashMap<String, Weak<tokio::sync::Mutex<()>>>>;

static LOCKS: LazyLock<Locks> = LazyLock::new(|| Mutex::new(HashMap::new()));

/// Held while a write to one path checks its condition and runs. Writes to
/// other paths aren't blocked.
pub struct PathLock {
    _guard: OwnedMutexGuard<()>,
}

/// Wait for the lock on `path` in a library or space.
pub async fn lock(kind: TargetKind, target_id: &str, path: &str) -> PathLock {
    let key = format!("{}:{target_id}:{}", kind.as_str(), normalize(path));
    let mutex = {
        let mut locks = LOCKS.lock().unwrap_or_else(|e| e.into_inner());
        // Forget locks nobody holds or waits for any more.
        locks.retain(|_, m| m.strong_count() > 0);
        match locks.get(&key).and_then(Weak::upgrade) {
            Some(m) => m,
            None => {
                let m = Arc::new(tokio::sync::Mutex::new(()));
                locks.insert(key, Arc::downgrade(&m));
                m
            }
        }
    };
    PathLock {
        _guard: mutex.lock_owned().await,
    }
}

/// Run `op` (a rename, move or delete of `path`) if `condition` holds for
/// what is at `path` now, holding the path's lock. A failed condition is a
/// plain `412`: these are cheap to retry.
pub async fn guarded<T, F>(
    pool: &DbPool,
    config: &AppConfig,
    kind: TargetKind,
    target_id: &str,
    path: &str,
    condition: &Precondition,
    op: F,
) -> Result<T, AppError>
where
    F: Future<Output = Result<T, AppError>>,
{
    let _lock = lock(kind, target_id, path).await;
    if !condition.is_empty() {
        let current = fingerprints::current(pool, config, kind, target_id, path).await?;
        if !condition.allows(current.as_ref().map(|(_, etag)| etag.as_str())) {
            let (current_id, current_etag) = current.unzip();
            return Err(AppError::PreconditionFailed(Box::new(
                PreconditionDetails {
                    current_etag,
                    current_id,
                    conflict_copy: None,
                },
            )));
        }
    }
    op.await
}

#[cfg(test)]
mod tests {
    use super::*;

    fn list(tags: &[&str]) -> Option<Tags> {
        Some(Tags::List(tags.iter().map(|t| t.to_string()).collect()))
    }

    #[test]
    fn parses_header_values() {
        assert_eq!(Tags::parse("*"), Some(Tags::Any));
        assert_eq!(Tags::parse("\"abc\""), list(&["abc"]));
        assert_eq!(Tags::parse("abc"), list(&["abc"]));
        assert_eq!(Tags::parse(" \"a\", W/\"b\" ,c"), list(&["a", "b", "c"]));
        assert_eq!(Tags::parse(""), None);
        assert_eq!(Tags::parse(" , "), None);
    }

    #[test]
    fn if_match() {
        let p = Precondition {
            if_match: list(&["a", "b"]),
            if_none_match: None,
        };
        assert!(p.allows(Some("a")));
        assert!(p.allows(Some("b")));
        assert!(!p.allows(Some("c")));
        assert!(!p.allows(None), "nothing there any more");

        let any = Precondition {
            if_match: Some(Tags::Any),
            if_none_match: None,
        };
        assert!(any.allows(Some("x")));
        assert!(!any.allows(None));
    }

    #[test]
    fn if_none_match() {
        let create = Precondition {
            if_match: None,
            if_none_match: Some(Tags::Any),
        };
        assert!(create.allows(None));
        assert!(!create.allows(Some("x")));

        let not_this = Precondition {
            if_match: None,
            if_none_match: list(&["a"]),
        };
        assert!(not_this.allows(None));
        assert!(not_this.allows(Some("b")));
        assert!(!not_this.allows(Some("a")));
        assert!(Precondition::none().allows(None));
        assert!(Precondition::none().allows(Some("a")));
    }

    #[tokio::test]
    async fn locks_are_per_path() {
        let held = lock(TargetKind::Library, "lib", "a.txt").await;
        // Another path is free.
        let _other = lock(TargetKind::Library, "lib", "b.txt").await;
        // The same path (however it's written) waits.
        let waiting = tokio::time::timeout(
            std::time::Duration::from_millis(50),
            lock(TargetKind::Library, "lib", "/a.txt"),
        )
        .await;
        assert!(waiting.is_err());
        drop(held);
        let _again = lock(TargetKind::Library, "lib", "a.txt").await;
    }
}
