//! Putting what's on disk into the bucket, and collecting the manifest.

use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::fs::File;
use std::io;
use std::path::{Component, Path, PathBuf};
use std::sync::Arc;

use base64::Engine;
use chrono::{DateTime, Utc};
use sqlx::sqlite::SqliteConnectOptions;
use sqlx::{ConnectOptions, Connection};

use super::manifest::{FileEntry, InlineFile, Manifest, Object, Skipped, FORMAT};
use super::walk::{self, Stamp, Tree};
use super::{blocking, failed, writer, BackupError};
use crate::backup::s3::objects::MAX_OBJECT;
use crate::backup::s3::Bucket;
use crate::db::DbPool;
use crate::services::blobs::{self, LocalStore};

/// Every file is hashed again after this long, changed or not.
const REHASH_AFTER_SECS: i64 = 30 * 24 * 3600;
/// Cache rows of files not hashed for this long belong to files that are gone.
const FORGET_AFTER_SECS: i64 = 90 * 24 * 3600;
const BLOB_MARKER: &str = "blobs/irondrive-store.json";

/// Refuse to make a set from a source that isn't all there: a set made from
/// an unmounted volume would look like everything had been deleted.
pub async fn check(pool: &DbPool, data_dir: &Path) -> Result<(), BackupError> {
    if !data_dir.is_dir() {
        return Err(failed(format!(
            "the data folder {} doesn't exist",
            data_dir.display()
        )));
    }
    crate::data_check::check(pool, data_dir)
        .await
        .map_err(failed)?
        .map_err(failed)?;
    for (query, folder) in [
        ("SELECT id FROM personal_libraries", "libraries"),
        ("SELECT id FROM spaces", "spaces"),
    ] {
        let ids: Vec<String> = sqlx::query_scalar(query).fetch_all(pool).await?;
        for id in ids {
            if !data_dir.join(folder).join(&id).is_dir() {
                return Err(failed(format!("the folder {folder}/{id} is missing")));
            }
        }
    }
    let store = LocalStore::new(data_dir.join("blobs"));
    blobs::usable(pool, &store).await.map_err(failed)
}

#[derive(sqlx::FromRow)]
struct Cached {
    size: i64,
    mtime_ns: i64,
    inode: i64,
    sha256: String,
    checked_at: i64,
}

#[derive(sqlx::FromRow)]
struct BlobRow {
    key: String,
    kind: String,
    size: i64,
    sha256: String,
}

/// What happened to one file.
enum Read {
    Stored { object: Object, stamp: Stamp },
    Damaged,
    Gone,
}

pub struct Source {
    pool: DbPool,
    data_dir: PathBuf,
    bucket: Arc<Bucket>,
    /// `files/<instance id>`.
    root: String,
    instance_id: String,
    /// Objects the bucket has, by name below `objects/`, with their size.
    present: HashMap<String, u64>,
    folders: BTreeSet<String>,
    files: BTreeMap<String, Object>,
    inline: BTreeMap<String, Vec<u8>>,
    skipped: BTreeMap<String, Skipped>,
    pub uploaded: u64,
    pub uploaded_bytes: u64,
}

fn object_name(sha256: &str) -> String {
    format!("{}/{sha256}", &sha256[..2.min(sha256.len())])
}

impl Source {
    pub async fn new(
        pool: &DbPool,
        data_dir: &Path,
        bucket: Arc<Bucket>,
        root: &str,
    ) -> Result<Self, BackupError> {
        let (b, folder) = (bucket.clone(), format!("{root}/objects"));
        let present = blocking(move || b.list_sizes(&folder)).await?;
        Ok(Self {
            pool: pool.clone(),
            data_dir: data_dir.to_path_buf(),
            bucket,
            root: root.to_string(),
            instance_id: blobs::instance_id(pool).await?,
            present,
            folders: BTreeSet::new(),
            files: BTreeMap::new(),
            inline: BTreeMap::new(),
            skipped: BTreeMap::new(),
            uploaded: 0,
            uploaded_bytes: 0,
        })
    }

    fn has(&self, object: &Object) -> bool {
        self.present.get(&object_name(&object.sha256)) == Some(&object.size)
    }

    /// Libraries and spaces. A second call adds what changed since the first;
    /// what disappeared in between stays listed.
    pub async fn server_files(&mut self) -> Result<(), BackupError> {
        let data_dir = self.data_dir.clone();
        let tree = blocking(move || -> io::Result<Tree> {
            let mut tree = Tree::default();
            walk::list(&data_dir, "libraries", &mut tree)?;
            walk::list(&data_dir, "spaces", &mut tree)?;
            Ok(tree)
        })
        .await?;
        self.folders.extend(tree.folders);
        for (path, reason) in tree.unsupported {
            self.skip(path, reason, false);
        }
        for (path, on_disk) in tree.metadata {
            self.keep_inline(path, on_disk).await?;
        }
        for (path, on_disk) in tree.files {
            self.server_file(path, on_disk).await?;
        }
        Ok(())
    }

    fn skip(&mut self, path: String, reason: &str, kept_earlier_copy: bool) {
        self.skipped.insert(
            path.clone(),
            Skipped {
                path,
                reason: reason.to_string(),
                kept_earlier_copy,
            },
        );
    }

    /// Keep a small unencrypted file in the manifest itself.
    async fn keep_inline(&mut self, path: String, on_disk: PathBuf) -> Result<(), BackupError> {
        let bytes = blocking(move || match std::fs::read(&on_disk) {
            Ok(bytes) => Ok(Some(bytes)),
            Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(None),
            Err(e) => Err(e),
        })
        .await?;
        if let Some(bytes) = bytes {
            self.inline.insert(path, bytes);
        }
        Ok(())
    }

    async fn cached(&self, path: &str) -> Result<Option<Cached>, sqlx::Error> {
        sqlx::query_as(
            "SELECT size, mtime_ns, inode, sha256, checked_at
             FROM file_backup_cache WHERE path = ?",
        )
        .bind(path)
        .fetch_optional(&self.pool)
        .await
    }

    async fn remember(&self, path: &str, stamp: Stamp, sha256: &str) -> Result<(), sqlx::Error> {
        sqlx::query(
            "INSERT INTO file_backup_cache (path, size, mtime_ns, inode, sha256, checked_at)
             VALUES (?, ?, ?, ?, ?, ?)
             ON CONFLICT (path) DO UPDATE SET size = excluded.size,
                 mtime_ns = excluded.mtime_ns, inode = excluded.inode,
                 sha256 = excluded.sha256, checked_at = excluded.checked_at",
        )
        .bind(path)
        .bind(stamp.size as i64)
        .bind(stamp.mtime_ns)
        .bind(stamp.inode as i64)
        .bind(sha256)
        .bind(Utc::now().timestamp())
        .execute(&self.pool)
        .await?;
        Ok(())
    }

    /// The object of an unchanged file the bucket already has, from the
    /// cache, without opening the file.
    fn unchanged(&self, cached: &Cached, stamp: Stamp) -> Option<Object> {
        let same = cached.size == stamp.size as i64
            && cached.mtime_ns == stamp.mtime_ns
            && cached.inode == stamp.inode as i64
            && Utc::now().timestamp() - cached.checked_at < REHASH_AFTER_SECS;
        let object = Object {
            sha256: cached.sha256.clone(),
            size: stamp.size,
        };
        (same && self.has(&object)).then_some(object)
    }

    /// Hash `on_disk` and upload it if the bucket lacks it, both from one
    /// open handle, so that an object always matches its name. `intact`
    /// decides whether the bytes are good enough to be stored.
    async fn store(
        &mut self,
        on_disk: PathBuf,
        intact: impl Fn(&walk::Hashed) -> bool + Send + 'static,
    ) -> Result<Read, BackupError> {
        let opened = blocking(move || -> io::Result<Option<(File, Stamp, walk::Hashed)>> {
            let mut file = match File::open(&on_disk) {
                Ok(file) => file,
                Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(None),
                Err(e) => return Err(e),
            };
            let stamp = Stamp::of(&file.metadata()?);
            if stamp.size > MAX_OBJECT {
                return Err(io::Error::other(format!(
                    "a file of {} bytes is over 5 GiB, which file backups can't upload yet",
                    stamp.size
                )));
            }
            let hashed = walk::hash(&mut file)?;
            Ok(Some((file, stamp, hashed)))
        })
        .await?;
        let Some((file, stamp, hashed)) = opened else {
            return Ok(Read::Gone);
        };
        if !intact(&hashed) {
            return Ok(Read::Damaged);
        }
        let object = Object {
            sha256: hashed.sha256,
            size: hashed.size,
        };
        if !self.has(&object) {
            let name = object_name(&object.sha256);
            let (bucket, key) = (self.bucket.clone(), format!("{}/objects/{name}", self.root));
            let sent = object.clone();
            blocking(move || bucket.put_open_file(&key, &file, sent.size, &sent.sha256)).await?;
            self.present.insert(name, object.size);
            self.uploaded += 1;
            self.uploaded_bytes += object.size;
        }
        Ok(Read::Stored { object, stamp })
    }

    async fn server_file(&mut self, path: String, on_disk: PathBuf) -> Result<(), BackupError> {
        let meta = match tokio::fs::metadata(&on_disk).await {
            Ok(meta) => meta,
            // Renamed or deleted since the listing.
            Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(()),
            Err(e) => return Err(e.into()),
        };
        let cached = self.cached(&path).await?;
        let known = cached
            .as_ref()
            .and_then(|c| self.unchanged(c, Stamp::of(&meta)));
        if let Some(object) = known {
            self.skipped.remove(&path);
            self.files.insert(path, object);
            return Ok(());
        }
        match self.store(on_disk, |hashed| hashed.intact).await? {
            Read::Stored { object, stamp } => {
                self.remember(&path, stamp, &object.sha256).await?;
                self.skipped.remove(&path);
                self.files.insert(path, object);
            }
            Read::Damaged => {
                // The last good copy, if the bucket still has one.
                let earlier = cached.and_then(|c| {
                    let object = Object {
                        sha256: c.sha256,
                        size: u64::try_from(c.size).ok()?,
                    };
                    self.has(&object).then_some(object)
                });
                let kept = earlier.is_some() || self.files.contains_key(&path);
                if let Some(object) = earlier {
                    self.files.insert(path.clone(), object);
                }
                self.skip(path, "it's damaged or not an IronDrive file", kept);
            }
            Read::Gone => {}
        }
        Ok(())
    }

    /// The blob store of end-to-end encrypted files, as the database
    /// snapshot lists it. A missing or altered blob fails the set.
    pub async fn blobs(&mut self, snapshot: &Path) -> Result<(), BackupError> {
        let mut conn = SqliteConnectOptions::new()
            .filename(snapshot)
            .read_only(true)
            .connect()
            .await?;
        let rows: Vec<BlobRow> = sqlx::query_as(
            "SELECT key, kind, size, sha256 FROM blobs
             WHERE store = 'local' AND released_at IS NULL ORDER BY key",
        )
        .fetch_all(&mut conn)
        .await?;
        conn.close().await?;

        let marker = self.data_dir.join(BLOB_MARKER);
        if marker.try_exists()? {
            self.keep_inline(BLOB_MARKER.to_string(), marker).await?;
        }
        for row in rows {
            let inside = Path::new(&row.key)
                .components()
                .all(|c| matches!(c, Component::Normal(_)));
            let size = u64::try_from(row.size).ok().filter(|_| inside);
            let Some(size) = size else {
                return Err(failed("the database lists a blob that can't be right"));
            };
            let path = format!("blobs/objects/{}", row.key);
            let on_disk = self.data_dir.join(&path);
            let object = Object {
                sha256: row.sha256,
                size,
            };
            let problem = || {
                failed(format!(
                    "blob {} is missing or doesn't match the database",
                    row.key
                ))
            };
            if row.kind == "keyring" {
                self.keep_inline(path.clone(), on_disk).await?;
                let good = self.inline.get(&path).is_some_and(|bytes| {
                    use sha2::{Digest, Sha256};
                    bytes.len() as u64 == object.size
                        && hex::encode(Sha256::digest(bytes)) == object.sha256
                });
                if !good {
                    return Err(problem());
                }
                continue;
            }
            // Blobs never change, so the cache needs only the name and size.
            let cached = self.cached(&path).await?;
            let meta = tokio::fs::metadata(&on_disk).await.map_err(|_| problem())?;
            let known = cached
                .as_ref()
                .and_then(|c| self.unchanged(c, Stamp::of(&meta)));
            if known.as_ref() != Some(&object) {
                let want = object.clone();
                let read = self
                    .store(on_disk, move |h| {
                        h.sha256 == want.sha256 && h.size == want.size
                    })
                    .await?;
                let Read::Stored { stamp, .. } = read else {
                    return Err(problem());
                };
                self.remember(&path, stamp, &object.sha256).await?;
            }
            self.files.insert(path, object);
        }
        Ok(())
    }

    /// Every object the manifest is going to list is in the bucket, with the
    /// right size.
    pub async fn verify(&mut self) -> Result<(), BackupError> {
        let (bucket, folder) = (self.bucket.clone(), format!("{}/objects", self.root));
        self.present = blocking(move || bucket.list_sizes(&folder)).await?;
        let missing = self.files.values().filter(|o| !self.has(o)).count();
        if missing > 0 {
            return Err(failed(format!(
                "{missing} uploaded files are missing from the bucket listing or have the wrong size"
            )));
        }
        sqlx::query("DELETE FROM file_backup_cache WHERE checked_at < ?")
            .bind(Utc::now().timestamp() - FORGET_AFTER_SECS)
            .execute(&self.pool)
            .await?;
        Ok(())
    }

    pub fn into_manifest(
        self,
        claim: &writer::Claim,
        created_at: DateTime<Utc>,
        database: Object,
    ) -> Manifest {
        let base64 = base64::engine::general_purpose::STANDARD;
        Manifest {
            format: FORMAT,
            instance_id: self.instance_id,
            writer_id: claim.writer_id.clone(),
            counter: claim.counter,
            created_at,
            database,
            folders: self.folders.into_iter().collect(),
            files: self
                .files
                .into_iter()
                .map(|(path, object)| FileEntry { path, object })
                .collect(),
            inline: self
                .inline
                .into_iter()
                .map(|(path, bytes)| InlineFile {
                    path,
                    data: base64.encode(bytes),
                })
                .collect(),
            skipped: self.skipped.into_values().collect(),
        }
    }
}
