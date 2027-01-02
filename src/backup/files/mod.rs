//! Off-site backup of file contents (docs/design/file-backups.md).
//!
//! [`make_set`] uploads every file of libraries, spaces and end-to-end
//! encrypted libraries that the bucket doesn't have yet, as
//! `objects/<aa>/<sha256>`, then a database copy and an encrypted manifest
//! that maps paths to objects. The files are already encrypted and are
//! uploaded as they are; their names only appear in the manifest.
//!
//! Nothing in the bucket is ever deleted here, and a set only exists once its
//! manifest is uploaded, which happens last. [`restore`] turns a set back
//! into a database and data folder.

pub mod manifest;
pub mod restore;
mod source;
mod walk;
mod writer;

use std::path::{Path, PathBuf};
use std::sync::Arc;

use chrono::{DateTime, Utc};

use super::s3::Bucket;
use super::{archive, BackupConfig, BackupError};
use crate::config::AppConfig;
use crate::db::DbPool;

use manifest::{Manifest, Object, Skipped};

/// Largest `writer` object worth reading.
const MAX_CLAIM: u64 = 4096;

/// What a run did.
#[derive(Debug)]
pub struct Report {
    /// Where the set is, relative to the bucket folder.
    pub set: String,
    pub files: usize,
    pub bytes: u64,
    pub uploaded: u64,
    pub uploaded_bytes: u64,
    /// Files that aren't in the set as they are now.
    pub skipped: Vec<Skipped>,
}

fn failed(what: impl std::fmt::Display) -> BackupError {
    BackupError::Failed(what.to_string())
}

/// Run blocking work (files and the bucket) off the async workers.
async fn blocking<T: Send + 'static, E: std::fmt::Display + Send + 'static>(
    work: impl FnOnce() -> Result<T, E> + Send + 'static,
) -> Result<T, BackupError> {
    tokio::task::spawn_blocking(work)
        .await
        .map_err(failed)?
        .map_err(failed)
}

/// Make one set in the configured bucket. `config` is the effective one
/// (saved settings applied). With `take_over`, claim the bucket folder even
/// though another installation wrote to it.
pub async fn make_set(
    pool: &DbPool,
    app: &AppConfig,
    config: &BackupConfig,
    take_over: bool,
) -> Result<Report, BackupError> {
    let bucket = config.s3.as_ref().ok_or_else(|| {
        failed("no bucket configured (Admin -> Backup settings, or IRONDRIVE_BACKUP_S3_*)")
    })?;
    let bucket = Arc::new(Bucket::new(bucket));
    let data_dir = PathBuf::from(&app.data_dir);
    source::check(pool, &data_dir).await?;
    let _lock = writer::lock(&data_dir)?;

    let instance = crate::services::blobs::instance_id(pool).await?;
    let run = Run {
        pool,
        app,
        config,
        bucket,
        root: format!("files/{instance}"),
    };
    let claim = run.claim(take_over).await?;

    super::create_private_dir(&config.dir).await?;
    let work = config
        .dir
        .join(format!(".files-{}", uuid::Uuid::new_v4().simple()));
    super::create_private_dir(&work).await?;
    let result = run.upload_set(&claim, &work).await;
    let _ = tokio::fs::remove_dir_all(&work).await;
    result
}

/// What every step of a run needs.
struct Run<'a> {
    pool: &'a DbPool,
    app: &'a AppConfig,
    config: &'a BackupConfig,
    bucket: Arc<Bucket>,
    /// `files/<instance id>`.
    root: String,
}

impl Run<'_> {
    async fn read_claim(&self) -> Result<Option<writer::Claim>, BackupError> {
        let (bucket, name) = (self.bucket.clone(), format!("{}/writer", self.root));
        let bytes = blocking(move || bucket.get_small(&name, MAX_CLAIM)).await?;
        bytes
            .map(|b| serde_json::from_slice(&b).map_err(|e| failed(format!("writer object: {e}"))))
            .transpose()
    }

    /// Check that this installation may write, and record that it does: in
    /// the data folder, the database, then the bucket.
    async fn claim(&self, take_over: bool) -> Result<writer::Claim, BackupError> {
        let data_dir = PathBuf::from(&self.app.data_dir);
        let local = writer::read_local(&data_dir)?;
        let database = writer::database_counter(self.pool).await?;
        let remote = self.read_claim().await?;
        let next =
            writer::next(local.as_ref(), database, remote.as_ref(), take_over).map_err(failed)?;
        writer::write_local(&data_dir, &next)?;
        writer::set_database_counter(self.pool, next.claim.counter).await?;

        let body = serde_json::to_vec(&next.claim).map_err(failed)?;
        let (bucket, name) = (self.bucket.clone(), format!("{}/writer", self.root));
        let temp = data_dir.join(format!(".writer-{}.part", uuid::Uuid::new_v4().simple()));
        blocking(move || {
            let result =
                std::fs::write(&temp, &body).and_then(|()| put_path(&bucket, &name, &temp));
            let _ = std::fs::remove_file(&temp);
            result
        })
        .await?;
        Ok(next.claim)
    }

    async fn upload_set(&self, claim: &writer::Claim, work: &Path) -> Result<Report, BackupError> {
        let data_dir = PathBuf::from(&self.app.data_dir);
        let mut source =
            source::Source::new(self.pool, &data_dir, self.bucket.clone(), &self.root).await?;

        // Files before the database (their keys are in it), blobs after it
        // (they're the ones it lists), then the files again for what changed.
        source.server_files().await?;
        let snapshot = work.join("db.sqlite");
        super::snapshot_to(self.pool, &snapshot).await?;
        source.blobs(&snapshot).await?;
        source.server_files().await?;
        source.verify().await?;

        let keys = self.config.archive_keys(self.app);
        let sealed_db = work.join("db.enc");
        let (from, to) = (snapshot, sealed_db.clone());
        blocking(move || archive::encrypt_file(&from, &to, &keys)).await?;
        super::verify_archive(&sealed_db, self.config, self.app).await?;

        // Another installation may have taken the folder over meanwhile.
        if self.read_claim().await?.as_ref() != Some(claim) {
            return Err(failed(
                "another installation took over this backup folder during the run",
            ));
        }

        let (set, created_at) = self.free_set_name().await?;
        let bucket = self.bucket.clone();
        let name = format!("{}/{set}/db.enc", self.root);
        let database = blocking(move || put_path(&bucket, &name, &sealed_db)).await?;

        let (uploaded, uploaded_bytes) = (source.uploaded, source.uploaded_bytes);
        let manifest = source.into_manifest(claim, created_at, database);
        let report = Report {
            set: set.clone(),
            files: manifest.files.len(),
            bytes: manifest.files.iter().map(|f| f.object.size).sum(),
            uploaded,
            uploaded_bytes,
            skipped: manifest.skipped.clone(),
        };
        self.upload_manifest(&set, manifest, work).await?;
        Ok(report)
    }

    /// The last upload of a run: the set exists once this is done.
    async fn upload_manifest(
        &self,
        set: &str,
        manifest: Manifest,
        work: &Path,
    ) -> Result<(), BackupError> {
        let plain = work.join("manifest.json");
        let sealed = work.join("manifest.enc");
        let opened = work.join("manifest.check");
        let keys = self.config.archive_keys(self.app);
        let bucket = self.bucket.clone();
        let name = format!("{}/{set}/manifest.enc", self.root);
        blocking(move || -> Result<(), BackupError> {
            let json = serde_json::to_vec(&manifest).map_err(failed)?;
            std::fs::write(&plain, &json)?;
            archive::encrypt_file(&plain, &sealed, &keys)?;
            // Only a manifest that opens again completes a set.
            archive::decrypt_file(&sealed, &opened, &keys)?;
            if std::fs::read(&opened)? != json {
                return Err(failed("the manifest could not be read back"));
            }
            put_path(&bucket, &name, &sealed)?;
            Ok(())
        })
        .await
    }

    /// `sets/<time>` that no set uses yet.
    async fn free_set_name(&self) -> Result<(String, DateTime<Utc>), BackupError> {
        for _ in 0..5 {
            let at = Utc::now();
            let set = format!("sets/{}", at.format("%Y%m%d-%H%M%S"));
            let (bucket, folder) = (self.bucket.clone(), format!("{}/{set}", self.root));
            if blocking(move || bucket.list_sizes(&folder))
                .await?
                .is_empty()
            {
                return Ok((set, at));
            }
            tokio::time::sleep(std::time::Duration::from_millis(1100)).await;
        }
        Err(failed(
            "sets with the current time already exist in the bucket; check the server's clock",
        ))
    }
}

/// Upload a file of our own making, returning its hash and size.
fn put_path(bucket: &Bucket, name: &str, path: &Path) -> std::io::Result<Object> {
    let mut file = std::fs::File::open(path)?;
    let hashed = walk::hash(&mut file)?;
    bucket.put_open_file(name, &file, hashed.size, &hashed.sha256)?;
    Ok(Object {
        sha256: hashed.sha256,
        size: hashed.size,
    })
}
