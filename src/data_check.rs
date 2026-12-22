//! Refuse to start when the database and the data folder don't belong
//! together.
//!
//! They usually live on separate volumes. If one isn't mounted, or points at
//! the wrong place, starting anyway is how data gets lost:
//!
//! - a new, empty database next to existing files gets a new master key and
//!   new accounts, and its scheduled backups push the real database's backups
//!   out of the retention window;
//! - a database whose folders are all missing (data volume not mounted) can't
//!   show anyone's files, and new folders would be created on the wrong disk.
//!
//! Set `IRONDRIVE_SKIP_DATA_CHECK=true` to start anyway.

use std::path::{Path, PathBuf};

use crate::db::DbPool;

pub const SKIP_ENV: &str = "IRONDRIVE_SKIP_DATA_CHECK";

/// Why the database and data folder don't match.
#[derive(Debug, PartialEq, Eq)]
pub enum Mismatch {
    /// No library or space in the database, but folders for some on disk.
    EmptyDatabase { folders: usize },
    /// Libraries or spaces in the database, but none of their folders exist.
    NoFolders { expected: usize },
}

impl std::fmt::Display for Mismatch {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Mismatch::EmptyDatabase { folders } => write!(
                f,
                "the database has no libraries or spaces, but the data folder already holds \
                 {folders} of them. The database volume is probably not mounted, or \
                 IRONDRIVE_DB_DIR points at the wrong place"
            ),
            Mismatch::NoFolders { expected } => write!(
                f,
                "the database lists {expected} libraries and spaces, but none of their folders \
                 exist. The data volume is probably not mounted, or IRONDRIVE_DATA_DIR points \
                 at the wrong place"
            ),
        }
    }
}

pub fn skip_requested() -> bool {
    std::env::var(SKIP_ENV)
        .map(|v| matches!(v.trim().to_ascii_lowercase().as_str(), "1" | "true" | "yes"))
        .unwrap_or(false)
}

/// Visible (not dot-prefixed) folders directly inside `dir`.
fn count_folders(dir: &Path) -> std::io::Result<usize> {
    let entries = match std::fs::read_dir(dir) {
        Ok(entries) => entries,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(0),
        Err(e) => return Err(e),
    };
    let mut n = 0;
    for entry in entries {
        let entry = entry?;
        if !entry.file_name().to_string_lossy().starts_with('.') && entry.file_type()?.is_dir() {
            n += 1;
        }
    }
    Ok(n)
}

/// Compare the libraries and spaces in the database with the folders in
/// `data_dir`. A few missing folders are logged; all of them missing, or
/// folders without any database records, is a [`Mismatch`].
pub async fn check(pool: &DbPool, data_dir: &Path) -> Result<Result<(), Mismatch>, String> {
    let libraries: Vec<String> = sqlx::query_scalar("SELECT id FROM personal_libraries")
        .fetch_all(pool)
        .await
        .map_err(|e| e.to_string())?;
    let spaces: Vec<String> = sqlx::query_scalar("SELECT id FROM spaces")
        .fetch_all(pool)
        .await
        .map_err(|e| e.to_string())?;
    let expected: Vec<PathBuf> = libraries
        .iter()
        .map(|id| data_dir.join("libraries").join(id))
        .chain(spaces.iter().map(|id| data_dir.join("spaces").join(id)))
        .collect();
    let data_dir = data_dir.to_path_buf();

    tokio::task::spawn_blocking(move || -> Result<Result<(), Mismatch>, String> {
        if expected.is_empty() {
            let folders = count_folders(&data_dir.join("libraries")).map_err(|e| e.to_string())?
                + count_folders(&data_dir.join("spaces")).map_err(|e| e.to_string())?;
            return Ok(if folders > 0 {
                Err(Mismatch::EmptyDatabase { folders })
            } else {
                Ok(())
            });
        }
        let missing: Vec<&PathBuf> = expected.iter().filter(|p| !p.is_dir()).collect();
        if missing.len() == expected.len() {
            return Ok(Err(Mismatch::NoFolders {
                expected: expected.len(),
            }));
        }
        for path in &missing {
            tracing::error!(path = %path.display(), "Folder for a library or space is missing");
        }
        Ok(Ok(()))
    })
    .await
    .map_err(|e| e.to_string())?
}

#[cfg(test)]
mod tests {
    use super::*;

    async fn pool(dir: &Path) -> DbPool {
        let url = format!("sqlite:{}/t.db?mode=rwc", dir.display());
        let pool = crate::db::init_pool(&url).await.unwrap();
        crate::db::run_migrations(&pool).await.unwrap();
        pool
    }

    async fn add_space(pool: &DbPool, id: &str) {
        sqlx::query(
            "INSERT INTO spaces (id, name, owner_type, owner_id, encrypted_data_key)
             VALUES (?, 'S', 'user', 'u', x'00')",
        )
        .bind(id)
        .execute(pool)
        .await
        .unwrap();
    }

    #[tokio::test]
    async fn fresh_install_passes() {
        let tmp = tempfile::tempdir().unwrap();
        let pool = pool(tmp.path()).await;
        let data = tmp.path().join("data");
        std::fs::create_dir_all(data.join("libraries")).unwrap();
        std::fs::create_dir_all(data.join(".chunks")).unwrap();
        assert_eq!(check(&pool, &data).await.unwrap(), Ok(()));
    }

    #[tokio::test]
    async fn empty_database_next_to_existing_folders_is_refused() {
        let tmp = tempfile::tempdir().unwrap();
        let pool = pool(tmp.path()).await;
        let data = tmp.path().join("data");
        std::fs::create_dir_all(data.join("libraries").join("old-lib")).unwrap();
        std::fs::create_dir_all(data.join("spaces").join("old-space")).unwrap();
        assert_eq!(
            check(&pool, &data).await.unwrap(),
            Err(Mismatch::EmptyDatabase { folders: 2 })
        );
    }

    #[tokio::test]
    async fn database_without_any_of_its_folders_is_refused() {
        let tmp = tempfile::tempdir().unwrap();
        let pool = pool(tmp.path()).await;
        add_space(&pool, "s1").await;
        add_space(&pool, "s2").await;
        let data = tmp.path().join("data");
        std::fs::create_dir_all(data.join("spaces")).unwrap();
        assert_eq!(
            check(&pool, &data).await.unwrap(),
            Err(Mismatch::NoFolders { expected: 2 })
        );

        // One folder present: start, and log the other.
        std::fs::create_dir_all(data.join("spaces").join("s1")).unwrap();
        assert_eq!(check(&pool, &data).await.unwrap(), Ok(()));
    }
}
