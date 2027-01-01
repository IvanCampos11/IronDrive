//! Which installation writes to the bucket folder (design §2).
//!
//! A restored or cloned server has the same instance ID, so a random writer
//! ID is also kept in the data folder and in the `writer` object. Every run
//! bumps a counter and a random stamp in both places and the counter in the
//! database. A copy that fell behind, or a database restored on its own, no
//! longer matches and writes nothing until the admin takes the folder over.

use std::fs::File;
use std::io::{self, Write};
use std::path::Path;

use serde::{Deserialize, Serialize};
use uuid::Uuid;

use crate::db::DbPool;

const LOCAL_FILE: &str = ".file-backup-writer.json";
const LOCK_FILE: &str = ".file-backup.lock";
const COUNTER_KEY: &str = "file_backup_counter";

/// The `writer` object.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct Claim {
    pub writer_id: String,
    pub counter: u64,
    pub stamp: String,
}

/// The copy in the data folder. `previous` is the stamp the bucket had, so
/// a failed upload of the `writer` object doesn't lock the server out.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Local {
    #[serde(flatten)]
    pub claim: Claim,
    pub previous: Option<String>,
}

const TAKE_OVER: &str = "If this server replaces the one that wrote there (after a restore), \
     run `irondrive backup files --take-over`. Don't do that while the other one is still running";

/// The claim to make for the next set, or why this installation may not
/// write. `database` is the counter the database holds.
pub fn next(
    local: Option<&Local>,
    database: Option<u64>,
    remote: Option<&Claim>,
    take_over: bool,
) -> Result<Local, String> {
    let writer_id = match (local, remote) {
        _ if take_over => Uuid::new_v4().to_string(),
        (Some(local), Some(remote)) => {
            let ours = &local.claim;
            if ours.writer_id != remote.writer_id
                || (remote.stamp != ours.stamp && Some(&remote.stamp) != local.previous.as_ref())
            {
                return Err(format!(
                    "another installation wrote to this backup folder since this one did. {TAKE_OVER}"
                ));
            }
            // One behind is a run that stopped between the two writes.
            let database = database.unwrap_or(0);
            if database > ours.counter || database.saturating_add(1) < ours.counter {
                return Err(format!(
                    "the database and the data folder come from different times (backup {database} \
                     and {}). {TAKE_OVER}",
                    ours.counter
                ));
            }
            ours.writer_id.clone()
        }
        (None, Some(_)) => {
            return Err(format!(
                "this backup folder already belongs to an installation. {TAKE_OVER}"
            ))
        }
        // An empty folder: a new setup, or another bucket.
        (local, None) => {
            local.map_or_else(|| Uuid::new_v4().to_string(), |l| l.claim.writer_id.clone())
        }
    };
    let before = remote
        .map(|r| r.counter)
        .max(local.map(|l| l.claim.counter))
        .unwrap_or(0);
    Ok(Local {
        claim: Claim {
            writer_id,
            counter: before + 1,
            stamp: Uuid::new_v4().to_string(),
        },
        previous: remote.map(|r| r.stamp.clone()),
    })
}

pub fn read_local(data_dir: &Path) -> io::Result<Option<Local>> {
    match std::fs::read(data_dir.join(LOCAL_FILE)) {
        Ok(bytes) => serde_json::from_slice(&bytes)
            .map(Some)
            .map_err(|e| io::Error::other(format!("{LOCAL_FILE}: {e}"))),
        Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(None),
        Err(e) => Err(e),
    }
}

/// Replace the local copy, durably.
pub fn write_local(data_dir: &Path, local: &Local) -> io::Result<()> {
    let temp = data_dir.join(format!("{LOCAL_FILE}.{}.part", Uuid::new_v4().simple()));
    let mut file = File::create(&temp)?;
    file.write_all(&serde_json::to_vec(local)?)?;
    file.sync_all()?;
    std::fs::rename(&temp, data_dir.join(LOCAL_FILE))?;
    File::open(data_dir)?.sync_all()
}

pub async fn database_counter(pool: &DbPool) -> Result<Option<u64>, sqlx::Error> {
    let value: Option<Vec<u8>> =
        sqlx::query_scalar("SELECT value FROM server_config WHERE key = ?")
            .bind(COUNTER_KEY)
            .fetch_optional(pool)
            .await?;
    Ok(value.and_then(|v| String::from_utf8(v).ok()?.parse().ok()))
}

pub async fn set_database_counter(pool: &DbPool, counter: u64) -> Result<(), sqlx::Error> {
    sqlx::query(
        "INSERT INTO server_config (key, value) VALUES (?, ?)
         ON CONFLICT (key) DO UPDATE SET value = excluded.value",
    )
    .bind(COUNTER_KEY)
    .bind(counter.to_string().into_bytes())
    .execute(pool)
    .await?;
    Ok(())
}

/// Held for the length of a run, so that two commands can't overlap.
pub struct Lock {
    _file: File,
}

pub fn lock(data_dir: &Path) -> io::Result<Lock> {
    let file = std::fs::OpenOptions::new()
        .create(true)
        .truncate(false)
        .write(true)
        .open(data_dir.join(LOCK_FILE))?;
    #[cfg(unix)]
    rustix::fs::flock(&file, rustix::fs::FlockOperation::NonBlockingLockExclusive)
        .map_err(|_| io::Error::other("a file backup is already running"))?;
    Ok(Lock { _file: file })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn first() -> Local {
        next(None, None, None, false).unwrap()
    }

    #[test]
    fn a_run_continues_from_its_own_claim() {
        let one = first();
        assert_eq!(one.claim.counter, 1);
        let two = next(Some(&one), Some(1), Some(&one.claim), false).unwrap();
        assert_eq!(two.claim.counter, 2);
        assert_eq!(two.claim.writer_id, one.claim.writer_id);
        // The `writer` object wasn't updated, then the database wasn't.
        assert!(next(Some(&two), Some(2), Some(&one.claim), false).is_ok());
        assert!(next(Some(&two), Some(1), Some(&two.claim), false).is_ok());
        assert!(next(Some(&one), None, None, false).is_ok());
    }

    #[test]
    fn copies_and_old_databases_are_refused() {
        let one = first();
        let two = next(Some(&one), Some(1), Some(&one.claim), false).unwrap();
        // A copy made before `two`, and a restored server without the file.
        assert!(next(Some(&one), Some(1), Some(&two.claim), false).is_err());
        assert!(next(None, Some(2), Some(&two.claim), false).is_err());
        let three = next(Some(&two), Some(2), Some(&two.claim), false).unwrap();
        assert!(next(Some(&three), Some(1), Some(&three.claim), false).is_err());
        assert!(next(Some(&three), Some(4), Some(&three.claim), false).is_err());

        let taken = next(None, None, Some(&three.claim), true).unwrap();
        assert_ne!(taken.claim.writer_id, three.claim.writer_id);
        assert_eq!(taken.claim.counter, 4);
        assert!(next(Some(&three), Some(3), Some(&taken.claim), false).is_err());
    }

    #[cfg(unix)]
    #[test]
    fn only_one_run_at_a_time() {
        let tmp = tempfile::tempdir().unwrap();
        let held = lock(tmp.path()).unwrap();
        assert!(lock(tmp.path()).is_err());
        drop(held);
        assert!(lock(tmp.path()).is_ok());
    }
}
