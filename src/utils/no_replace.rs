//! Moving files and folders without ever replacing what's already there.
//!
//! `rename(2)` silently replaces a file at the destination, and checking
//! first leaves a gap in which another request (an upload, a restore, a
//! second rename) can put one there. For files, a hard link closes the gap:
//! `link(2)` fails if the destination exists, atomically. Folders can't be
//! hard-linked, but `rename(2)` never replaces a file or a non-empty folder
//! with a folder, so only an empty folder could be replaced, and that is
//! checked for.

use std::io;
use std::path::{Path, PathBuf};

/// Move `from` to `to`. Fails with [`io::ErrorKind::AlreadyExists`] if
/// anything is at `to`, leaving both untouched.
pub async fn rename(from: PathBuf, to: PathBuf) -> io::Result<()> {
    tokio::task::spawn_blocking(move || rename_blocking(&from, &to))
        .await
        .map_err(io::Error::other)?
}

fn exists(path: &Path) -> bool {
    std::fs::symlink_metadata(path).is_ok()
}

fn already_exists() -> io::Error {
    io::Error::new(io::ErrorKind::AlreadyExists, "destination already exists")
}

fn rename_blocking(from: &Path, to: &Path) -> io::Result<()> {
    if exists(to) {
        return Err(already_exists());
    }
    if std::fs::symlink_metadata(from)?.is_dir() {
        return std::fs::rename(from, to);
    }
    match std::fs::hard_link(from, to) {
        Ok(()) => {
            if let Err(e) = std::fs::remove_file(from) {
                // Both names point at the file: nothing is lost, so the move
                // counts as done.
                tracing::warn!(from = %from.display(), error = %e,
                    "Moved a file but could not remove its old name");
            }
            Ok(())
        }
        Err(e)
            if matches!(
                e.kind(),
                io::ErrorKind::AlreadyExists | io::ErrorKind::NotFound
            ) =>
        {
            Err(e)
        }
        // No hard links here (some filesystems, or a file owned by another
        // user with protected_hardlinks on): fall back to a checked rename.
        Err(_) => {
            if exists(to) {
                return Err(already_exists());
            }
            std::fs::rename(from, to)
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn moves_a_file_to_a_free_name() {
        let dir = tempfile::tempdir().unwrap();
        let (a, b) = (dir.path().join("a"), dir.path().join("b"));
        std::fs::write(&a, "one").unwrap();
        rename_blocking(&a, &b).unwrap();
        assert!(!a.exists());
        assert_eq!(std::fs::read_to_string(&b).unwrap(), "one");
    }

    #[test]
    fn never_replaces_a_file() {
        let dir = tempfile::tempdir().unwrap();
        let (a, b) = (dir.path().join("a"), dir.path().join("b"));
        std::fs::write(&a, "one").unwrap();
        std::fs::write(&b, "two").unwrap();
        let err = rename_blocking(&a, &b).unwrap_err();
        assert_eq!(err.kind(), io::ErrorKind::AlreadyExists);
        assert_eq!(std::fs::read_to_string(&a).unwrap(), "one");
        assert_eq!(std::fs::read_to_string(&b).unwrap(), "two");
    }

    #[test]
    fn moves_a_folder_but_never_onto_another() {
        let dir = tempfile::tempdir().unwrap();
        let (a, b, c) = (
            dir.path().join("a"),
            dir.path().join("b"),
            dir.path().join("c"),
        );
        std::fs::create_dir(&a).unwrap();
        std::fs::write(a.join("f"), "x").unwrap();
        std::fs::create_dir(&b).unwrap();
        let err = rename_blocking(&a, &b).unwrap_err();
        assert_eq!(err.kind(), io::ErrorKind::AlreadyExists);
        assert!(a.join("f").exists());

        rename_blocking(&a, &c).unwrap();
        assert_eq!(std::fs::read_to_string(c.join("f")).unwrap(), "x");
        assert!(!a.exists());
    }

    #[test]
    fn a_missing_source_is_not_found() {
        let dir = tempfile::tempdir().unwrap();
        let err = rename_blocking(&dir.path().join("a"), &dir.path().join("b")).unwrap_err();
        assert_eq!(err.kind(), io::ErrorKind::NotFound);
    }
}
