//! The local blob store: objects as files under `<data_dir>/blobs/objects`.
//!
//! A write goes to `tmp/`, is counted, hashed and synced, then linked into
//! place without replacing anything (`no_replace`), and the folder is
//! synced. Temp files of writes that a crash interrupted stay in `tmp/` and
//! are listed by the integrity scan, never removed automatically.
//!
//! Writes need the store's marker. Only [`BlobStore::write_marker`] makes
//! the store's folder: if the volume goes away while the server runs, a
//! write fails instead of starting a new store on whatever disk is left
//! under the mount point.

use std::io;
use std::path::{Path, PathBuf};

use sha2::{Digest, Sha256};
use tokio::io::{AsyncReadExt, AsyncSeekExt, AsyncWriteExt};

use super::{BlobStore, Reader};
use crate::utils::no_replace;

const MARKER: &str = "irondrive-store.json";
const OBJECTS: &str = "objects";
const TMP: &str = "tmp";

pub struct LocalStore {
    root: PathBuf,
}

impl LocalStore {
    pub fn new(root: PathBuf) -> Self {
        LocalStore { root }
    }

    /// The file of `key`. Keys are made by the server (`content/…`,
    /// `keyring/…`), but are checked anyway so nothing outside `objects/`
    /// can be named.
    fn path(&self, key: &str) -> io::Result<PathBuf> {
        let fine = !key.is_empty()
            && key.split('/').all(|part| {
                !part.is_empty()
                    && part != "."
                    && part != ".."
                    && part
                        .bytes()
                        .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
            });
        if !fine {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "invalid object key",
            ));
        }
        Ok(self.root.join(OBJECTS).join(key))
    }
}

fn invalid(what: &str) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, what.to_string())
}

async fn sync_dir(dir: &Path) -> io::Result<()> {
    tokio::fs::File::open(dir).await?.sync_all().await
}

/// Create `dir` and any missing parents up to `root`, syncing each parent
/// whose listing changed so the new folders survive a power loss.
async fn create_dirs(root: &Path, dir: &Path) -> io::Result<()> {
    let mut missing = Vec::new();
    let mut at = dir;
    while !tokio::fs::try_exists(at).await? {
        missing.push(at.to_path_buf());
        match at.parent() {
            Some(p) if p.starts_with(root) || p == root => at = p,
            _ => break,
        }
    }
    for d in missing.iter().rev() {
        match tokio::fs::create_dir(d).await {
            Ok(()) => {}
            Err(e) if e.kind() == io::ErrorKind::AlreadyExists => {}
            Err(e) => return Err(e),
        }
        if let Some(parent) = d.parent() {
            sync_dir(parent).await?;
        }
    }
    Ok(())
}

#[rocket::async_trait]
impl BlobStore for LocalStore {
    fn name(&self) -> &'static str {
        "local"
    }

    async fn put(&self, key: &str, mut src: Reader, len: u64, sha256: [u8; 32]) -> io::Result<()> {
        let path = self.path(key)?;
        if !tokio::fs::try_exists(self.root.join(MARKER)).await? {
            return Err(io::Error::new(
                io::ErrorKind::NotFound,
                "the blob store has no marker (is the data volume mounted?)",
            ));
        }
        if tokio::fs::try_exists(&path).await? {
            return Err(io::Error::new(
                io::ErrorKind::AlreadyExists,
                "object exists",
            ));
        }
        let tmp_dir = self.root.join(TMP);
        create_dirs(&self.root, &tmp_dir).await?;
        let tmp = tmp_dir.join(format!("{}.part", uuid::Uuid::new_v4().simple()));
        let written = async {
            let mut file = tokio::fs::OpenOptions::new()
                .write(true)
                .create_new(true)
                .open(&tmp)
                .await?;
            let mut hasher = Sha256::new();
            let mut count = 0u64;
            let mut buf = vec![0u8; 256 * 1024];
            loop {
                let n = src.read(&mut buf).await?;
                if n == 0 {
                    break;
                }
                count += n as u64;
                if count > len {
                    return Err(invalid("more bytes than declared"));
                }
                hasher.update(&buf[..n]);
                file.write_all(&buf[..n]).await?;
            }
            if count != len {
                return Err(invalid("fewer bytes than declared"));
            }
            if <[u8; 32]>::from(hasher.finalize()) != sha256 {
                return Err(invalid("SHA-256 doesn't match"));
            }
            file.flush().await?;
            file.sync_all().await?;
            drop(file);
            let dir = path
                .parent()
                .ok_or_else(|| invalid("object without a folder"))?;
            create_dirs(&self.root, dir).await?;
            no_replace::rename(tmp.clone(), path.clone()).await?;
            sync_dir(dir).await
        }
        .await;
        if written.is_err() {
            let _ = tokio::fs::remove_file(&tmp).await;
        }
        written
    }

    async fn read(&self, key: &str, offset: u64, len: Option<u64>) -> io::Result<Reader> {
        let mut file = tokio::fs::File::open(self.path(key)?).await?;
        if offset > 0 {
            file.seek(std::io::SeekFrom::Start(offset)).await?;
        }
        Ok(match len {
            Some(n) => Box::pin(file.take(n)),
            None => Box::pin(file),
        })
    }

    async fn size(&self, key: &str) -> io::Result<Option<u64>> {
        match tokio::fs::metadata(self.path(key)?).await {
            Ok(m) if m.is_file() => Ok(Some(m.len())),
            Ok(_) => Err(invalid("not a file")),
            Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(None),
            Err(e) => Err(e),
        }
    }

    async fn delete(&self, key: &str) -> io::Result<()> {
        let path = self.path(key)?;
        match tokio::fs::remove_file(&path).await {
            Ok(()) => {}
            Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(()),
            Err(e) => return Err(e),
        }
        if let Some(dir) = path.parent() {
            sync_dir(dir).await?;
        }
        Ok(())
    }

    async fn list(&self) -> io::Result<Vec<String>> {
        let objects = self.root.join(OBJECTS);
        tokio::task::spawn_blocking(move || {
            let mut keys = Vec::new();
            let mut stack = vec![objects.clone()];
            while let Some(dir) = stack.pop() {
                let entries = match std::fs::read_dir(&dir) {
                    Ok(e) => e,
                    Err(e) if e.kind() == io::ErrorKind::NotFound => continue,
                    Err(e) => return Err(e),
                };
                for entry in entries {
                    let entry = entry?;
                    let path = entry.path();
                    if entry.file_type()?.is_dir() {
                        stack.push(path);
                    } else if let Ok(rel) = path.strip_prefix(&objects) {
                        keys.push(rel.to_string_lossy().replace('\\', "/"));
                    }
                }
            }
            keys.sort();
            Ok(keys)
        })
        .await
        .map_err(io::Error::other)?
    }

    async fn leftovers(&self) -> io::Result<Vec<String>> {
        let mut out = Vec::new();
        let mut entries = match tokio::fs::read_dir(self.root.join(TMP)).await {
            Ok(e) => e,
            Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(out),
            Err(e) => return Err(e),
        };
        while let Some(entry) = entries.next_entry().await? {
            out.push(format!("{TMP}/{}", entry.file_name().to_string_lossy()));
        }
        out.sort();
        Ok(out)
    }

    async fn marker(&self) -> io::Result<Option<String>> {
        match tokio::fs::read(self.root.join(MARKER)).await {
            Ok(bytes) => {
                let v: serde_json::Value =
                    serde_json::from_slice(&bytes).map_err(|_| invalid("unreadable marker"))?;
                Ok(v["instance_id"].as_str().map(str::to_string))
            }
            Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(None),
            Err(e) => Err(e),
        }
    }

    async fn write_marker(&self, instance_id: &str) -> io::Result<()> {
        create_dirs(&self.root, &self.root).await?;
        let body = serde_json::json!({ "server": "IronDrive", "instance_id": instance_id });
        let bytes = serde_json::to_vec_pretty(&body).map_err(io::Error::other)?;
        let tmp = self
            .root
            .join(format!(".{MARKER}.{}", uuid::Uuid::new_v4().simple()));
        let mut file = tokio::fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(&tmp)
            .await?;
        file.write_all(&bytes).await?;
        file.sync_all().await?;
        drop(file);
        let placed = no_replace::rename(tmp.clone(), self.root.join(MARKER)).await;
        if placed.is_err() {
            let _ = tokio::fs::remove_file(&tmp).await;
        }
        placed?;
        sync_dir(&self.root).await
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn reader(bytes: &'static [u8]) -> Reader {
        Box::pin(bytes)
    }

    fn sha(bytes: &[u8]) -> [u8; 32] {
        Sha256::digest(bytes).into()
    }

    async fn store(dir: &tempfile::TempDir) -> LocalStore {
        let store = LocalStore::new(dir.path().join("blobs"));
        store.write_marker("test").await.unwrap();
        store
    }

    #[tokio::test]
    async fn writes_reads_and_never_replaces() {
        let dir = tempfile::tempdir().unwrap();
        let store = store(&dir).await;
        let key = "content/ab/ab-1";
        store
            .put(key, reader(b"hello"), 5, sha(b"hello"))
            .await
            .unwrap();
        assert_eq!(store.size(key).await.unwrap(), Some(5));
        let mut out = Vec::new();
        store
            .read(key, 1, Some(3))
            .await
            .unwrap()
            .read_to_end(&mut out)
            .await
            .unwrap();
        assert_eq!(out, b"ell");
        let err = store
            .put(key, reader(b"other"), 5, sha(b"other"))
            .await
            .unwrap_err();
        assert_eq!(err.kind(), io::ErrorKind::AlreadyExists);
        assert_eq!(store.list().await.unwrap(), vec![key.to_string()]);
        assert!(store.leftovers().await.unwrap().is_empty());
    }

    #[tokio::test]
    async fn refuses_wrong_lengths_and_hashes_and_leaves_nothing() {
        let dir = tempfile::tempdir().unwrap();
        let store = store(&dir).await;
        for (bytes, len, hash) in [
            (&b"hello"[..], 4, sha(b"hello")),
            (&b"hello"[..], 6, sha(b"hello")),
            (&b"hello"[..], 5, sha(b"hellp")),
        ] {
            let src: Reader = Box::pin(bytes);
            let err = store.put("content/aa/x", src, len, hash).await.unwrap_err();
            assert_eq!(err.kind(), io::ErrorKind::InvalidData);
        }
        assert_eq!(store.size("content/aa/x").await.unwrap(), None);
        assert!(store.leftovers().await.unwrap().is_empty());
    }

    #[tokio::test]
    async fn keys_stay_inside_the_store() {
        let dir = tempfile::tempdir().unwrap();
        let store = LocalStore::new(dir.path().join("blobs"));
        for key in ["", "../x", "a/../b", "/abs", "a//b", "a/b.c"] {
            assert!(store.size(key).await.is_err(), "{key:?}");
        }
    }

    #[tokio::test]
    async fn writes_need_the_marker_and_never_make_the_store() {
        let dir = tempfile::tempdir().unwrap();
        // A store whose volume isn't there: nothing is written, and no
        // folder appears where the volume should be.
        let store = LocalStore::new(dir.path().join("blobs"));
        let err = store
            .put("content/ab/ab-1", reader(b"hello"), 5, sha(b"hello"))
            .await
            .unwrap_err();
        assert_eq!(err.kind(), io::ErrorKind::NotFound);
        assert!(!dir.path().join("blobs").exists());

        // The same once the marker is gone from a store that had one.
        let store = self::store(&dir).await;
        std::fs::remove_file(dir.path().join("blobs").join(MARKER)).unwrap();
        assert!(store
            .put("content/ab/ab-1", reader(b"hello"), 5, sha(b"hello"))
            .await
            .is_err());
        assert!(store.list().await.unwrap().is_empty());
    }

    #[tokio::test]
    async fn marker_is_written_once() {
        let dir = tempfile::tempdir().unwrap();
        let store = LocalStore::new(dir.path().join("blobs"));
        assert_eq!(store.marker().await.unwrap(), None);
        store.write_marker("abc").await.unwrap();
        assert_eq!(store.marker().await.unwrap().as_deref(), Some("abc"));
        assert!(store.write_marker("def").await.is_err());
        assert_eq!(store.marker().await.unwrap().as_deref(), Some("abc"));
    }
}
