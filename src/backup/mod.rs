//! Database backups.
//!
//! - [`run`]: snapshot the database (`VACUUM INTO`), check the snapshot with
//!   `PRAGMA integrity_check`, encrypt it into
//!   `<backup dir>/irondrive-YYYYMMDD-HHMMSS.db.enc`, read it back (decrypt
//!   and check again), copy it to the configured S3 bucket ([`s3`]), and
//!   keep the newest
//!   `IRONDRIVE_BACKUP_KEEP` in both places. Runs every
//!   `IRONDRIVE_BACKUP_INTERVAL_HOURS` ([`schedule`]), from the admin page
//!   and from `irondrive backup`. [`settings`] saved from the admin page
//!   replace the environment's.
//! - [`export`]: `irondrive backup <dir>`, a plain copy laid out like the
//!   server's volumes (`db/irondrive.db`, optionally `data/`).
//! - [`upgrade`]: a plain snapshot before new migrations run.
//!
//! - [`files`]: `irondrive backup files`, an incremental copy of the file
//!   contents in the bucket.
//!
//! The database holds every wrapped key (master key envelope, account key
//! pairs, library and space keys) but no file contents. File contents live
//! in `data/libraries`, `data/spaces` and `data/blobs`, already encrypted;
//! they aren't copied by scheduled backups. `IRONDRIVE_SECRET_KEY` is never written into
//! a backup unless an export asks for it.

pub mod archive;
pub mod cli;
pub mod files;
pub mod probe;
pub mod s3;
pub mod schedule;
pub mod settings;
pub mod upgrade;

use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};

use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use sqlx::sqlite::SqliteConnectOptions;
use sqlx::{ConnectOptions, Connection};

use crate::config::AppConfig;
use crate::db::DbPool;

use archive::ArchiveKeys;

const ARCHIVE_PREFIX: &str = "irondrive-";
const ARCHIVE_SUFFIX: &str = ".db.enc";
const STATUS_KEY: &str = "backup_status";
const OFFSITE_STATUS_KEY: &str = "backup_offsite_status";
/// Longest schedule accepted: a year.
pub const MAX_INTERVAL_HOURS: u64 = 24 * 366;

/// Backup settings, from `IRONDRIVE_BACKUP_*` environment variables.
#[derive(Clone)]
pub struct BackupConfig {
    /// Where archives and pre-upgrade snapshots are written.
    pub dir: PathBuf,
    /// Archives to keep; 0 keeps all.
    pub keep: usize,
    /// Encrypt archives with this instead of the server secret key.
    pub passphrase: Option<String>,
    /// Hours between scheduled backups; 0 turns the schedule off.
    pub interval_hours: u64,
    /// Bucket that receives a copy of every archive.
    pub s3: Option<s3::S3Config>,
    /// `IRONDRIVE_BACKUP_S3_ALLOW_HTTP`, which also governs an endpoint
    /// saved from the admin page.
    pub s3_allow_http: bool,
}

impl std::fmt::Debug for BackupConfig {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("BackupConfig")
            .field("dir", &self.dir)
            .field("keep", &self.keep)
            .field(
                "passphrase",
                &self.passphrase.as_ref().map(|_| "<redacted>"),
            )
            .field("interval_hours", &self.interval_hours)
            .field("s3", &self.s3)
            .finish()
    }
}

impl BackupConfig {
    /// Read the settings from the environment. Panics with a message naming
    /// the variable when one is invalid, like the rest of the configuration.
    pub fn from_env(app: &AppConfig) -> Self {
        let passphrase = std::env::var("IRONDRIVE_BACKUP_PASSPHRASE")
            .ok()
            .filter(|p| !p.is_empty());
        let var = |key: &str| {
            if key == "IRONDRIVE_BACKUP_PASSPHRASE" {
                // Used as given: leading or trailing spaces are part of it.
                return passphrase.clone();
            }
            std::env::var(key)
                .ok()
                .map(|v| v.trim().to_string())
                .filter(|v| !v.is_empty())
        };
        Self::from_vars(app, var).unwrap_or_else(|e| panic!("{e}"))
    }

    /// Read the settings through `var` (trimmed, empty as unset).
    pub fn from_vars(
        app: &AppConfig,
        var: impl Fn(&str) -> Option<String>,
    ) -> Result<Self, String> {
        fn parse<T: std::str::FromStr>(
            value: Option<String>,
            key: &str,
            default: T,
        ) -> Result<T, String>
        where
            T::Err: std::fmt::Display,
        {
            match value {
                Some(v) => v
                    .parse()
                    .map_err(|e| format!("{key} is set but could not be parsed: {e}")),
                None => Ok(default),
            }
        }
        let interval_hours = parse(
            var("IRONDRIVE_BACKUP_INTERVAL_HOURS"),
            "IRONDRIVE_BACKUP_INTERVAL_HOURS",
            24,
        )?;
        if interval_hours > MAX_INTERVAL_HOURS {
            return Err(format!(
                "IRONDRIVE_BACKUP_INTERVAL_HOURS can be at most {MAX_INTERVAL_HOURS} (0 turns scheduled backups off)"
            ));
        }
        Ok(Self {
            dir: var("IRONDRIVE_BACKUP_DIR")
                .map(PathBuf::from)
                .unwrap_or_else(|| Path::new(&app.db_dir).join("backups")),
            keep: parse(var("IRONDRIVE_BACKUP_KEEP"), "IRONDRIVE_BACKUP_KEEP", 7)?,
            passphrase: var("IRONDRIVE_BACKUP_PASSPHRASE"),
            interval_hours,
            s3: s3::S3Config::from_vars(&var)?,
            s3_allow_http: s3::allow_http(&var)?,
        })
    }

    #[cfg(test)]
    pub fn for_tests(dir: PathBuf) -> Self {
        Self {
            dir,
            keep: 7,
            passphrase: None,
            interval_hours: 0,
            s3: None,
            s3_allow_http: false,
        }
    }

    pub fn archive_keys(&self, app: &AppConfig) -> ArchiveKeys {
        ArchiveKeys::new(app, self.passphrase.as_deref())
    }
}

/// Outcome of the last backup, kept in `server_config`.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct BackupStatus {
    pub at: DateTime<Utc>,
    pub ok: bool,
    /// Archive name on success, error message on failure.
    pub detail: String,
    pub size_bytes: Option<u64>,
    /// Off-site copy of this backup; `None` when no bucket is configured
    /// or the local backup failed.
    #[serde(default)]
    pub offsite: Option<OffsiteStatus>,
}

/// Outcome of copying an archive to the bucket.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct OffsiteStatus {
    pub ok: bool,
    /// Bucket and folder on success, error message on failure.
    pub detail: String,
}

/// The last attempt to copy an archive off-site, kept apart from
/// [`BackupStatus`] so a later local failure doesn't hide it.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct LastOffsite {
    pub at: DateTime<Utc>,
    /// The archive it tried to copy.
    pub archive: String,
    pub ok: bool,
    pub detail: String,
}

/// A finished backup.
#[derive(Debug)]
pub struct Archive {
    pub path: PathBuf,
    pub size_bytes: u64,
    /// Off-site copy, when a bucket is configured. The local archive is
    /// kept whether or not the upload worked.
    pub offsite: Option<OffsiteStatus>,
}

#[derive(Debug, thiserror::Error)]
pub enum BackupError {
    #[error("a backup is already running")]
    AlreadyRunning,
    #[error("{0}")]
    Failed(String),
}

impl From<std::io::Error> for BackupError {
    fn from(e: std::io::Error) -> Self {
        Self::Failed(e.to_string())
    }
}

impl From<sqlx::Error> for BackupError {
    fn from(e: sqlx::Error) -> Self {
        Self::Failed(format!("database: {e}"))
    }
}

impl From<archive::ArchiveError> for BackupError {
    fn from(e: archive::ArchiveError) -> Self {
        Self::Failed(format!("encryption: {e}"))
    }
}

static RUNNING: AtomicBool = AtomicBool::new(false);

/// Clears [`RUNNING`] when a backup ends, however it ends.
struct RunGuard;
impl Drop for RunGuard {
    fn drop(&mut self) {
        RUNNING.store(false, Ordering::SeqCst);
    }
}

/// Whether a backup is running in this process.
pub fn is_running() -> bool {
    RUNNING.load(Ordering::SeqCst)
}

/// Take an encrypted backup now, prune old ones and record the outcome.
/// `config` is the environment's; saved [`settings`] are applied here.
pub async fn run(
    pool: &DbPool,
    app: &AppConfig,
    config: &BackupConfig,
) -> Result<Archive, BackupError> {
    if RUNNING.swap(true, Ordering::SeqCst) {
        return Err(BackupError::AlreadyRunning);
    }
    let _guard = RunGuard;

    let effective = settings::effective(pool, app, config).await;
    if let Some(problem) = &effective.problem {
        tracing::error!(problem = %problem, "Saved backup settings can't be used");
    }
    let result = run_inner(pool, app, &effective).await;
    if let Ok(Archive {
        path,
        offsite: Some(offsite),
        ..
    }) = &result
    {
        let last = LastOffsite {
            at: Utc::now(),
            archive: file_name(path),
            ok: offsite.ok,
            detail: offsite.detail.clone(),
        };
        if let Err(e) = save_json(pool, OFFSITE_STATUS_KEY, &last).await {
            tracing::warn!(error = %e, "Could not record the off-site result");
        }
    }
    let status = match &result {
        Ok(archive) => BackupStatus {
            at: Utc::now(),
            ok: true,
            detail: file_name(&archive.path),
            size_bytes: Some(archive.size_bytes),
            offsite: archive.offsite.clone(),
        },
        Err(e) => BackupStatus {
            at: Utc::now(),
            ok: false,
            detail: e.to_string(),
            size_bytes: None,
            offsite: None,
        },
    };
    match &result {
        Ok(archive) => tracing::info!(
            archive = %archive.path.display(),
            bytes = archive.size_bytes,
            "Database backed up"
        ),
        Err(e) => tracing::error!(error = %e, "Backup failed"),
    }
    if let Err(e) = save_json(pool, STATUS_KEY, &status).await {
        tracing::warn!(error = %e, "Could not record the backup result");
    }
    result
}

async fn run_inner(
    pool: &DbPool,
    app: &AppConfig,
    effective: &settings::Effective,
) -> Result<Archive, BackupError> {
    let config = &effective.config;
    create_private_dir(&config.dir).await?;
    let name = archive_name(Utc::now());
    let dest = config.dir.join(&name);
    if tokio::fs::try_exists(&dest).await? {
        return Err(BackupError::Failed(format!("{name} already exists")));
    }

    let snapshot = config
        .dir
        .join(format!(".snapshot-{}.db", uuid::Uuid::new_v4().simple()));
    let part = config.dir.join(format!(".{name}.part"));
    let result = async {
        snapshot_to(pool, &snapshot).await?;
        let keys = config.archive_keys(app);
        let (src, tmp) = (snapshot.clone(), part.clone());
        tokio::task::spawn_blocking(move || archive::encrypt_file(&src, &tmp, &keys))
            .await
            .map_err(|e| BackupError::Failed(e.to_string()))??;
        tokio::fs::rename(&part, &dest).await?;
        sync_dir(&config.dir).await;
        Ok::<_, BackupError>(())
    }
    .await;
    let _ = tokio::fs::remove_file(&snapshot).await;
    if result.is_err() {
        let _ = tokio::fs::remove_file(&part).await;
    }
    result?;

    // Read the new archive back before older ones are pruned or it goes
    // off-site: an archive that can't be restored mustn't replace one that can.
    if let Err(e) = verify_archive(&dest, config, app).await {
        let _ = tokio::fs::remove_file(&dest).await;
        return Err(BackupError::Failed(format!(
            "the new backup could not be read back, so older backups were kept: {e}"
        )));
    }

    let size_bytes = tokio::fs::metadata(&dest).await?.len();
    let pruned = prune_except(
        &config.dir,
        ARCHIVE_PREFIX,
        ARCHIVE_SUFFIX,
        config.keep,
        Some(&name),
    );
    if let Err(e) = pruned.await {
        tracing::warn!(error = %e, "Could not remove old backups");
    }

    let mut offsite = match &config.s3 {
        Some(bucket) => Some(copy_offsite(bucket, &name, &dest, config.keep).await),
        None => None,
    };
    if let Some(problem) = &effective.problem {
        // Reported as a failure even when the environment's bucket took the
        // copy, so that it gets noticed.
        offsite = Some(OffsiteStatus {
            ok: false,
            detail: match offsite {
                Some(copy) if copy.ok => format!("copy went to {}, but {problem}", copy.detail),
                Some(copy) => format!("{}; {problem}", copy.detail),
                None => format!("copy was not made: {problem}"),
            },
        });
    }
    Ok(Archive {
        path: dest,
        size_bytes,
        offsite,
    })
}

/// Decrypt `archive` into a temp file next to it and run
/// `PRAGMA integrity_check` on the result.
async fn verify_archive(
    archive: &Path,
    config: &BackupConfig,
    app: &AppConfig,
) -> Result<(), BackupError> {
    let plain = config
        .dir
        .join(format!(".verify-{}.db", uuid::Uuid::new_v4().simple()));
    let keys = config.archive_keys(app);
    let (src, dest) = (archive.to_path_buf(), plain.clone());
    let decrypted = tokio::task::spawn_blocking(move || archive::decrypt_file(&src, &dest, &keys))
        .await
        .map_err(|e| BackupError::Failed(e.to_string()))
        .and_then(|r| r.map_err(BackupError::from));
    let result = match decrypted {
        Ok(()) => integrity_check(&plain).await,
        Err(e) => Err(e),
    };
    let _ = tokio::fs::remove_file(&plain).await;
    result
}

/// Persist renames in `dir` (best effort).
async fn sync_dir(dir: &Path) {
    if let Ok(dir) = tokio::fs::File::open(dir).await {
        let _ = dir.sync_all().await;
    }
}

/// Upload a finished archive to the bucket and prune it there.
async fn copy_offsite(
    config: &s3::S3Config,
    name: &str,
    path: &Path,
    keep: usize,
) -> OffsiteStatus {
    let place = config.describe();
    let (config, name, path) = (config.clone(), name.to_string(), path.to_path_buf());
    let result = tokio::task::spawn_blocking(move || {
        upload_and_prune(&s3::Bucket::new(&config), &name, &path, keep)
    })
    .await
    .unwrap_or_else(|e| Err(std::io::Error::other(e.to_string())));
    match result {
        Ok(removed) => {
            tracing::info!(bucket = %place, removed = removed.len(), "Backup copied off-site");
            OffsiteStatus {
                ok: true,
                detail: place,
            }
        }
        Err(e) => {
            tracing::error!(error = %e, bucket = %place, "Off-site backup upload failed");
            OffsiteStatus {
                ok: false,
                detail: format!("upload to {place} failed: {e}"),
            }
        }
    }
}

/// Upload the archive at `path` as `name`, then delete all but the newest
/// `keep` archives in the store (`keep == 0` keeps everything). Refuses
/// anything that isn't an encrypted archive. Returns the names removed.
pub fn upload_and_prune(
    store: &dyn s3::Store,
    name: &str,
    path: &Path,
    keep: usize,
) -> std::io::Result<Vec<String>> {
    if !is_archive_name(name) || !archive::is_encrypted_archive(path)? {
        return Err(std::io::Error::other(format!(
            "{} is not an encrypted backup archive; not uploading it",
            path.display()
        )));
    }
    store.put_file(name, path)?;
    let mut removed = Vec::new();
    // Never the archive just uploaded, even when the folder holds names that
    // sort after it (another server's, or a clock that moved back).
    for old in old_archives(store.list()?, keep)
        .into_iter()
        .filter(|old| old != name)
    {
        match store.delete(&old) {
            Ok(()) => removed.push(old),
            Err(e) => {
                tracing::warn!(error = %e, archive = %old, "Could not remove an old off-site backup")
            }
        }
    }
    Ok(removed)
}

fn is_archive_name(name: &str) -> bool {
    name.starts_with(ARCHIVE_PREFIX) && name.ends_with(ARCHIVE_SUFFIX)
}

/// Archive names among `names`, newest first.
pub fn newest_first(names: impl IntoIterator<Item = String>) -> Vec<String> {
    let mut names: Vec<String> = names.into_iter().filter(|n| is_archive_name(n)).collect();
    names.sort_unstable_by(|a, b| b.cmp(a));
    names.dedup();
    names
}

/// The archives among `names` beyond the newest `keep`; none when `keep`
/// is 0. Other names are never selected.
fn old_archives(names: impl IntoIterator<Item = String>, keep: usize) -> Vec<String> {
    if keep == 0 {
        return Vec::new();
    }
    newest_first(names).into_iter().skip(keep).collect()
}

/// Write a consistent copy of the live database to `dest` (which must not
/// exist) and check it with `PRAGMA integrity_check`.
pub async fn snapshot_to(pool: &DbPool, dest: &Path) -> Result<(), BackupError> {
    if tokio::fs::try_exists(dest).await? {
        return Err(BackupError::Failed(format!(
            "{} already exists",
            dest.display()
        )));
    }
    let target = dest
        .to_str()
        .ok_or_else(|| BackupError::Failed("backup path must be valid UTF-8".into()))?;
    sqlx::query("VACUUM INTO ?")
        .bind(target)
        .execute(pool)
        .await?;
    restrict_permissions(dest).await;
    let check = integrity_check(dest).await;
    if check.is_err() {
        let _ = tokio::fs::remove_file(dest).await;
    }
    check
}

/// Open a database file read-only and run `PRAGMA integrity_check`.
pub async fn integrity_check(path: &Path) -> Result<(), BackupError> {
    let mut conn = SqliteConnectOptions::new()
        .filename(path)
        .read_only(true)
        .connect()
        .await?;
    let rows: Vec<String> = sqlx::query_scalar("PRAGMA integrity_check")
        .fetch_all(&mut conn)
        .await?;
    conn.close().await?;
    if rows == ["ok"] {
        Ok(())
    } else {
        Err(BackupError::Failed(format!(
            "integrity check failed: {}",
            rows.join("; ")
        )))
    }
}

/// `irondrive-YYYYMMDD-HHMMSS.db.enc`; names sort by time.
fn archive_name(at: DateTime<Utc>) -> String {
    format!(
        "{ARCHIVE_PREFIX}{}{ARCHIVE_SUFFIX}",
        at.format("%Y%m%d-%H%M%S")
    )
}

/// Archives in `dir`, newest first.
pub async fn list_archives(dir: &Path) -> std::io::Result<Vec<String>> {
    list_matching(dir, ARCHIVE_PREFIX, ARCHIVE_SUFFIX).await
}

async fn list_matching(dir: &Path, prefix: &str, suffix: &str) -> std::io::Result<Vec<String>> {
    let mut names = Vec::new();
    let mut entries = match tokio::fs::read_dir(dir).await {
        Ok(entries) => entries,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(names),
        Err(e) => return Err(e),
    };
    while let Some(entry) = entries.next_entry().await? {
        if let Ok(name) = entry.file_name().into_string() {
            if name.starts_with(prefix)
                && name.ends_with(suffix)
                && entry.file_type().await?.is_file()
            {
                names.push(name);
            }
        }
    }
    names.sort_unstable_by(|a, b| b.cmp(a));
    Ok(names)
}

/// Delete all but the newest `keep` files in `dir` named `<prefix>…<suffix>`.
/// `keep == 0` keeps everything. Returns the names removed.
pub async fn prune(
    dir: &Path,
    prefix: &str,
    suffix: &str,
    keep: usize,
) -> std::io::Result<Vec<String>> {
    prune_except(dir, prefix, suffix, keep, None).await
}

/// [`prune`], never removing `protect`.
async fn prune_except(
    dir: &Path,
    prefix: &str,
    suffix: &str,
    keep: usize,
    protect: Option<&str>,
) -> std::io::Result<Vec<String>> {
    if keep == 0 {
        return Ok(Vec::new());
    }
    let mut removed = Vec::new();
    for name in list_matching(dir, prefix, suffix)
        .await?
        .into_iter()
        .skip(keep)
        .filter(|name| Some(name.as_str()) != protect)
    {
        tokio::fs::remove_file(dir.join(&name)).await?;
        removed.push(name);
    }
    Ok(removed)
}

/// The last recorded backup outcome, if any.
pub async fn last_status(pool: &DbPool) -> Option<BackupStatus> {
    load_json(pool, STATUS_KEY).await
}

/// The last recorded off-site copy, if any.
pub async fn last_offsite(pool: &DbPool) -> Option<LastOffsite> {
    load_json(pool, OFFSITE_STATUS_KEY).await
}

async fn load_json<T: serde::de::DeserializeOwned>(pool: &DbPool, key: &str) -> Option<T> {
    let value: Option<Vec<u8>> =
        sqlx::query_scalar("SELECT value FROM server_config WHERE key = ?")
            .bind(key)
            .fetch_optional(pool)
            .await
            .ok()
            .flatten();
    value.and_then(|v| serde_json::from_slice(&v).ok())
}

async fn save_json(pool: &DbPool, key: &str, value: &impl Serialize) -> Result<(), BackupError> {
    let json = serde_json::to_vec(value).map_err(|e| BackupError::Failed(e.to_string()))?;
    sqlx::query(
        "INSERT INTO server_config (key, value) VALUES (?, ?)
         ON CONFLICT (key) DO UPDATE SET value = excluded.value",
    )
    .bind(key)
    .bind(json)
    .execute(pool)
    .await?;
    Ok(())
}

/// Create `dir` (and parents); a new directory is private to its owner.
pub(crate) async fn create_private_dir(dir: &Path) -> std::io::Result<()> {
    if tokio::fs::try_exists(dir).await? {
        return Ok(());
    }
    tokio::fs::create_dir_all(dir).await?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let _ = tokio::fs::set_permissions(dir, std::fs::Permissions::from_mode(0o700)).await;
    }
    Ok(())
}

async fn restrict_permissions(path: &Path) {
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let _ = tokio::fs::set_permissions(path, std::fs::Permissions::from_mode(0o600)).await;
    }
    #[cfg(not(unix))]
    let _ = path;
}

fn file_name(path: &Path) -> String {
    path.file_name()
        .map(|n| n.to_string_lossy().into_owned())
        .unwrap_or_default()
}

// ---------------------------------------------------------------------------
// Export
// ---------------------------------------------------------------------------

/// What [`export`] wrote.
#[derive(Debug, Default)]
pub struct Exported {
    pub database: PathBuf,
    pub files: Option<u64>,
    pub secret_key: bool,
}

/// Write a plain copy of the server to `dest` (a new or empty folder),
/// laid out like the container volumes:
///
/// - `db/irondrive.db`: consistent snapshot of the database.
/// - `data/libraries`, `data/spaces` (`with_files`): the encrypted files,
///   copied *before* the database snapshot so every copied library and
///   space has its key in the snapshot.
/// - `data/blobs` (`with_files`): the blob store of end-to-end encrypted
///   files, copied *after* the snapshot. Blobs never change and are only
///   deleted a grace period after nothing uses them, so every blob the
///   snapshot uses is still there; the export fails if one isn't copied.
/// - `data/.secret_key` (`with_secret_key`): `IRONDRIVE_SECRET_KEY`. With it
///   the export alone opens every server-tier file; store it accordingly.
pub async fn export(
    pool: &DbPool,
    app: &AppConfig,
    dest: &Path,
    with_files: bool,
    with_secret_key: bool,
) -> Result<Exported, BackupError> {
    let not_empty = match std::fs::read_dir(dest) {
        Ok(mut entries) => entries.next().is_some(),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => false,
        Err(e) => return Err(e.into()),
    };
    if not_empty {
        return Err(BackupError::Failed(format!(
            "{} must be a new or empty folder",
            dest.display()
        )));
    }
    if with_secret_key && app.secret_key.trim().is_empty() {
        return Err(BackupError::Failed(
            "no secret key found (IRONDRIVE_SECRET_KEY or <data dir>/.secret_key)".into(),
        ));
    }
    create_private_dir(dest).await?;
    create_private_dir(&dest.join("db")).await?;
    create_private_dir(&dest.join("data")).await?;

    let mut report = Exported::default();
    let copy = |sub: &str| {
        let from = Path::new(&app.data_dir).join(sub);
        let to = dest.join("data").join(sub);
        async move {
            match tokio::task::spawn_blocking(move || copy_tree(&from, &to)).await {
                Ok(copied) => copied.map_err(BackupError::from),
                Err(e) => Err(BackupError::Failed(e.to_string())),
            }
        }
    };
    let mut copied = 0;
    if with_files {
        for sub in ["libraries", "spaces"] {
            copied += copy(sub).await?;
        }
    }

    report.database = dest.join("db").join("irondrive.db");
    snapshot_to(pool, &report.database).await?;

    if with_files {
        copied += copy("blobs").await?;
        check_blobs(&report.database, &dest.join("data").join("blobs")).await?;
        report.files = Some(copied);
    }

    if with_secret_key {
        let path = dest.join("data").join(".secret_key");
        tokio::fs::write(&path, format!("{}\n", app.secret_key.trim())).await?;
        restrict_permissions(&path).await;
        report.secret_key = true;
    }
    Ok(report)
}

/// Every blob the snapshot at `db` uses (not released) is in the copied
/// store at `blobs`, with its size. Otherwise the export would restore to
/// versions without their data, so it fails, naming what's missing.
async fn check_blobs(db: &Path, blobs: &Path) -> Result<(), BackupError> {
    let mut conn = SqliteConnectOptions::new()
        .filename(db)
        .read_only(true)
        .connect()
        .await?;
    let rows: Vec<(String, i64)> = sqlx::query_as(
        "SELECT key, size FROM blobs WHERE store = 'local' AND released_at IS NULL ORDER BY key",
    )
    .fetch_all(&mut conn)
    .await?;
    conn.close().await?;
    let objects = blobs.join("objects");
    let missing: Vec<String> = rows
        .into_iter()
        .filter(|(key, size)| {
            let path = Path::new(key);
            let inside = path
                .components()
                .all(|c| matches!(c, std::path::Component::Normal(_)));
            let copied = std::fs::metadata(objects.join(path))
                .is_ok_and(|m| m.is_file() && i64::try_from(m.len()) == Ok(*size));
            !(inside && copied)
        })
        .map(|(key, _)| key)
        .collect();
    match missing.first() {
        None => Ok(()),
        Some(first) => Err(BackupError::Failed(format!(
            "{} blobs the database uses weren't copied (first: {first}). Is the data volume mounted?",
            missing.len()
        ))),
    }
}

/// Copy a directory tree, skipping symlinks and in-progress `.part` files.
/// Returns the number of files copied. A missing `from` copies nothing.
fn copy_tree(from: &Path, to: &Path) -> std::io::Result<u64> {
    if !from.exists() {
        return Ok(0);
    }
    std::fs::create_dir_all(to)?;
    let mut copied = 0;
    for entry in std::fs::read_dir(from)? {
        let entry = entry?;
        let kind = entry.file_type()?;
        let target = to.join(entry.file_name());
        if kind.is_dir() {
            copied += copy_tree(&entry.path(), &target)?;
        } else if kind.is_file() && !entry.file_name().to_string_lossy().ends_with(".part") {
            std::fs::copy(entry.path(), &target)?;
            copied += 1;
        }
    }
    Ok(copied)
}

#[cfg(test)]
pub(crate) mod tests {
    use super::s3::Store;
    use super::*;

    pub(crate) fn test_app_config(dir: &str) -> AppConfig {
        use base64::Engine;
        AppConfig {
            secret_key: base64::engine::general_purpose::STANDARD.encode([0xABu8; 32]),
            data_dir: format!("{dir}/data"),
            db_dir: format!("{dir}/db"),
            default_quota_bytes: 1 << 30,
            max_upload_bytes: 1 << 30,
            session_expiry_hours: 168,
            chunk_size_bytes: 8 << 20,
            chunk_upload_expiry_hours: 24,
            max_parallel_chunks: 4,
            integrity_scan_enabled: false,
            integrity_scan_interval_hours: 168,
            registration_enabled: true,
            secure_cookies: false,
            trash_retention_days: 30,
        }
    }

    async fn test_pool(app: &AppConfig) -> DbPool {
        tokio::fs::create_dir_all(&app.db_dir).await.unwrap();
        let pool = crate::db::init_pool(&app.db_url()).await.unwrap();
        crate::db::run_migrations(&pool).await.unwrap();
        crate::services::crypto_service::bootstrap_master_key(&pool, &app.secret_key)
            .await
            .unwrap();
        sqlx::query("CREATE TABLE marker (v TEXT)")
            .execute(&pool)
            .await
            .unwrap();
        sqlx::query("INSERT INTO marker VALUES ('still here')")
            .execute(&pool)
            .await
            .unwrap();
        pool
    }

    async fn marker(path: &Path) -> String {
        let mut conn = SqliteConnectOptions::new()
            .filename(path)
            .read_only(true)
            .connect()
            .await
            .unwrap();
        sqlx::query_scalar("SELECT v FROM marker")
            .fetch_one(&mut conn)
            .await
            .unwrap()
    }

    /// `run` allows one backup per process; tests that call it take turns.
    pub(crate) static RUN_LOCK: tokio::sync::Mutex<()> = tokio::sync::Mutex::const_new(());

    fn backup_config(dir: &Path, keep: usize, passphrase: Option<&str>) -> BackupConfig {
        BackupConfig {
            dir: dir.join("backups"),
            keep,
            passphrase: passphrase.map(str::to_string),
            interval_hours: 0,
            s3: None,
            s3_allow_http: false,
        }
    }

    #[tokio::test]
    async fn snapshot_is_a_readable_database() {
        let tmp = tempfile::tempdir().unwrap();
        let app = test_app_config(tmp.path().to_str().unwrap());
        let pool = test_pool(&app).await;
        let dest = tmp.path().join("copy.db");
        snapshot_to(&pool, &dest).await.unwrap();
        integrity_check(&dest).await.unwrap();
        assert_eq!(marker(&dest).await, "still here");
        assert!(snapshot_to(&pool, &dest).await.is_err(), "never overwrites");
    }

    #[tokio::test]
    async fn run_writes_an_encrypted_archive_that_decrypts_to_the_database() {
        let tmp = tempfile::tempdir().unwrap();
        let app = test_app_config(tmp.path().to_str().unwrap());
        let pool = test_pool(&app).await;
        let config = backup_config(tmp.path(), 7, None);
        let _turn = RUN_LOCK.lock().await;

        let archive = run(&pool, &app, &config).await.unwrap();
        assert!(is_archive_name(&file_name(&archive.path)));
        let raw = std::fs::read(&archive.path).unwrap();
        assert!(raw.starts_with(b"IDBK"));
        assert!(!raw.windows(10).any(|w| w == b"still here"));
        // No snapshot or partial file left behind.
        let leftovers: Vec<_> = std::fs::read_dir(&config.dir)
            .unwrap()
            .filter_map(|e| e.ok())
            .filter(|e| e.file_name().to_string_lossy().starts_with('.'))
            .collect();
        assert!(leftovers.is_empty());

        let out = tmp.path().join("restored.db");
        archive::decrypt_file(&archive.path, &out, &config.archive_keys(&app)).unwrap();
        integrity_check(&out).await.unwrap();
        assert_eq!(marker(&out).await, "still here");

        let status = last_status(&pool).await.unwrap();
        assert!(status.ok);
        assert_eq!(status.detail, file_name(&archive.path));
        assert_eq!(status.size_bytes, Some(archive.size_bytes));
    }

    #[tokio::test]
    async fn a_failed_backup_is_recorded() {
        let tmp = tempfile::tempdir().unwrap();
        let app = test_app_config(tmp.path().to_str().unwrap());
        let pool = test_pool(&app).await;
        // A file where the backup folder should be.
        std::fs::write(tmp.path().join("backups"), b"").unwrap();
        let config = backup_config(tmp.path(), 7, None);
        let _turn = RUN_LOCK.lock().await;
        assert!(run(&pool, &app, &config).await.is_err());
        let status = last_status(&pool).await.unwrap();
        assert!(!status.ok);
        assert!(!is_running());
    }

    #[tokio::test]
    async fn a_damaged_archive_fails_verification() {
        let tmp = tempfile::tempdir().unwrap();
        let app = test_app_config(tmp.path().to_str().unwrap());
        let pool = test_pool(&app).await;
        let config = backup_config(tmp.path(), 7, None);
        let _turn = RUN_LOCK.lock().await;
        let archive = run(&pool, &app, &config).await.unwrap();
        verify_archive(&archive.path, &config, &app).await.unwrap();

        let mut raw = std::fs::read(&archive.path).unwrap();
        let middle = raw.len() / 2;
        raw[middle] ^= 0xFF;
        std::fs::write(&archive.path, raw).unwrap();
        assert!(verify_archive(&archive.path, &config, &app).await.is_err());
        let leftovers = std::fs::read_dir(&config.dir)
            .unwrap()
            .filter(|e| {
                let name = e.as_ref().unwrap().file_name();
                name.to_string_lossy().starts_with(".verify-")
            })
            .count();
        assert_eq!(leftovers, 0);
    }

    #[tokio::test]
    async fn prune_keeps_the_newest() {
        let tmp = tempfile::tempdir().unwrap();
        let dir = tmp.path();
        let mut names = Vec::new();
        for day in 1..=5 {
            let at = DateTime::parse_from_rfc3339(&format!("2026-01-0{day}T03:00:00Z"))
                .unwrap()
                .with_timezone(&Utc);
            let name = archive_name(at);
            std::fs::write(dir.join(&name), b"x").unwrap();
            names.push(name);
        }
        std::fs::write(dir.join("unrelated.db"), b"x").unwrap();
        std::fs::write(dir.join("pre-upgrade-001-to-002-20260101-000000.db"), b"x").unwrap();

        assert!(prune(dir, ARCHIVE_PREFIX, ARCHIVE_SUFFIX, 0)
            .await
            .unwrap()
            .is_empty());
        let removed = prune(dir, ARCHIVE_PREFIX, ARCHIVE_SUFFIX, 2).await.unwrap();
        assert_eq!(
            removed,
            vec![names[2].clone(), names[1].clone(), names[0].clone()]
        );
        assert_eq!(
            list_archives(dir).await.unwrap(),
            vec![names[4].clone(), names[3].clone()]
        );
        assert!(dir.join("unrelated.db").exists());
        assert!(dir
            .join("pre-upgrade-001-to-002-20260101-000000.db")
            .exists());
    }

    /// A bucket in memory.
    #[derive(Default)]
    struct MemoryStore {
        objects: std::sync::Mutex<std::collections::BTreeMap<String, Vec<u8>>>,
        fail_deletes: bool,
    }

    impl s3::Store for MemoryStore {
        fn put_file(&self, name: &str, source: &Path) -> std::io::Result<()> {
            let bytes = std::fs::read(source)?;
            self.objects.lock().unwrap().insert(name.into(), bytes);
            Ok(())
        }
        fn get_file(&self, name: &str, dest: &Path) -> std::io::Result<()> {
            let bytes = self.objects.lock().unwrap().get(name).cloned();
            std::fs::write(dest, bytes.ok_or(std::io::ErrorKind::NotFound)?)
        }
        fn list(&self) -> std::io::Result<Vec<String>> {
            Ok(self.objects.lock().unwrap().keys().cloned().collect())
        }
        fn delete(&self, name: &str) -> std::io::Result<()> {
            if self.fail_deletes {
                return Err(std::io::Error::other("denied"));
            }
            self.objects.lock().unwrap().remove(name);
            Ok(())
        }
    }

    fn day(n: u32) -> String {
        archive_name(
            DateTime::parse_from_rfc3339(&format!("2026-01-{n:02}T03:00:00Z"))
                .unwrap()
                .with_timezone(&Utc),
        )
    }

    #[test]
    fn remote_prune_keeps_the_newest_archives_only() {
        let tmp = tempfile::tempdir().unwrap();
        let file = tmp.path().join("a.db.enc");
        std::fs::write(&file, b"IDBK\x01rest").unwrap();
        let store = MemoryStore::default();
        for n in [3, 1, 2] {
            store
                .objects
                .lock()
                .unwrap()
                .insert(day(n), b"old".to_vec());
        }
        store
            .objects
            .lock()
            .unwrap()
            .insert("notes.txt".into(), b"x".to_vec());

        let removed = upload_and_prune(&store, &day(4), &file, 2).unwrap();
        assert_eq!(removed, vec![day(2), day(1)]);
        let left = store.list().unwrap();
        assert_eq!(left, vec![day(3), day(4), "notes.txt".to_string()]);
        assert_eq!(
            store.objects.lock().unwrap()[&day(4)],
            b"IDBK\x01rest".to_vec()
        );

        // keep = 0 keeps everything.
        let removed = upload_and_prune(&store, &day(5), &file, 0).unwrap();
        assert!(removed.is_empty());
        assert_eq!(store.list().unwrap().len(), 4);

        // A delete that fails doesn't fail the upload.
        let stubborn = MemoryStore {
            fail_deletes: true,
            ..Default::default()
        };
        for n in 1..=3 {
            stubborn
                .objects
                .lock()
                .unwrap()
                .insert(day(n), b"old".to_vec());
        }
        assert!(upload_and_prune(&stubborn, &day(4), &file, 1)
            .unwrap()
            .is_empty());
        assert_eq!(stubborn.list().unwrap().len(), 4);
    }

    #[test]
    fn the_uploaded_archive_is_never_pruned() {
        let tmp = tempfile::tempdir().unwrap();
        let file = tmp.path().join("a.db.enc");
        std::fs::write(&file, b"IDBK\x01").unwrap();
        let store = MemoryStore::default();
        for n in 5..=6 {
            store
                .objects
                .lock()
                .unwrap()
                .insert(day(n), b"newer".to_vec());
        }
        let removed = upload_and_prune(&store, &day(1), &file, 1).unwrap();
        assert!(!removed.contains(&day(1)));
        assert!(store.list().unwrap().contains(&day(1)));
    }

    #[test]
    fn only_encrypted_archives_are_uploaded() {
        let tmp = tempfile::tempdir().unwrap();
        let plain = tmp.path().join("irondrive.db");
        std::fs::write(&plain, b"SQLite format 3\0").unwrap();
        let store = MemoryStore::default();
        assert!(upload_and_prune(&store, &day(1), &plain, 7).is_err());
        let empty = tmp.path().join("empty");
        std::fs::write(&empty, b"").unwrap();
        assert!(upload_and_prune(&store, &day(1), &empty, 7).is_err());
        let encrypted = tmp.path().join("x");
        std::fs::write(&encrypted, b"IDBK\x01").unwrap();
        assert!(upload_and_prune(&store, "irondrive.db", &encrypted, 7).is_err());
        assert!(store.list().unwrap().is_empty());
    }

    #[test]
    fn old_archives_ignores_other_names() {
        let names = vec![day(1), "x".into(), day(3), day(2), day(3)];
        assert_eq!(newest_first(names.clone()), vec![day(3), day(2), day(1)]);
        assert_eq!(old_archives(names.clone(), 1), vec![day(2), day(1)]);
        assert!(old_archives(names.clone(), 0).is_empty());
        assert!(old_archives(names, 5).is_empty());
    }

    #[test]
    fn config_from_vars() {
        let tmp = tempfile::tempdir().unwrap();
        let app = test_app_config(tmp.path().to_str().unwrap());
        let from = |pairs: &[(&str, &str)]| {
            let map: std::collections::HashMap<String, String> = pairs
                .iter()
                .map(|(k, v)| (k.to_string(), v.to_string()))
                .collect();
            BackupConfig::from_vars(&app, |k| map.get(k).cloned())
        };

        let defaults = from(&[]).unwrap();
        assert_eq!(defaults.interval_hours, 24);
        assert_eq!(defaults.keep, 7);
        assert!(defaults.s3.is_none());
        assert_eq!(defaults.dir, Path::new(&app.db_dir).join("backups"));

        let set = from(&[
            ("IRONDRIVE_BACKUP_INTERVAL_HOURS", "0"),
            ("IRONDRIVE_BACKUP_KEEP", "30"),
            ("IRONDRIVE_BACKUP_S3_BUCKET", "b"),
            ("IRONDRIVE_BACKUP_S3_REGION", "auto"),
            ("IRONDRIVE_BACKUP_S3_ACCESS_KEY_ID", "id"),
            ("IRONDRIVE_BACKUP_S3_SECRET_ACCESS_KEY", "secret"),
        ])
        .unwrap();
        assert_eq!(set.interval_hours, 0);
        assert_eq!(set.keep, 30);
        assert_eq!(set.s3.unwrap().region, "auto");

        assert!(from(&[("IRONDRIVE_BACKUP_INTERVAL_HOURS", "daily")]).is_err());
        assert!(from(&[("IRONDRIVE_BACKUP_INTERVAL_HOURS", "-1")]).is_err());
        assert!(from(&[("IRONDRIVE_BACKUP_INTERVAL_HOURS", "100000")]).is_err());
        assert!(from(&[("IRONDRIVE_BACKUP_S3_BUCKET", "b")]).is_err());
    }

    #[test]
    fn archive_names_sort_by_time() {
        let a = archive_name(
            DateTime::parse_from_rfc3339("2026-01-02T03:04:05Z")
                .unwrap()
                .with_timezone(&Utc),
        );
        let b = archive_name(
            DateTime::parse_from_rfc3339("2026-11-28T00:00:00Z")
                .unwrap()
                .with_timezone(&Utc),
        );
        assert_eq!(a, "irondrive-20260102-030405.db.enc");
        assert!(b > a);
        assert!(is_archive_name(&a));
        assert!(!is_archive_name("irondrive.db"));
    }

    #[tokio::test]
    async fn export_copies_database_files_and_optionally_the_key() {
        let tmp = tempfile::tempdir().unwrap();
        let app = test_app_config(tmp.path().to_str().unwrap());
        let pool = test_pool(&app).await;
        let lib = Path::new(&app.data_dir).join("libraries/lib-1/docs");
        std::fs::create_dir_all(&lib).unwrap();
        std::fs::write(lib.join("a.bin"), b"ciphertext").unwrap();
        std::fs::write(lib.join(".a.bin.123.part"), b"partial").unwrap();
        std::fs::create_dir_all(Path::new(&app.data_dir).join(".chunks/up-1")).unwrap();

        let dest = tmp.path().join("export");
        let report = export(&pool, &app, &dest, true, true).await.unwrap();
        assert_eq!(report.files, Some(1));
        assert!(report.secret_key);
        assert_eq!(marker(&dest.join("db/irondrive.db")).await, "still here");
        assert_eq!(
            std::fs::read(dest.join("data/libraries/lib-1/docs/a.bin")).unwrap(),
            b"ciphertext"
        );
        assert!(!dest
            .join("data/libraries/lib-1/docs/.a.bin.123.part")
            .exists());
        assert!(!dest.join("data/.chunks").exists());
        assert_eq!(
            std::fs::read_to_string(dest.join("data/.secret_key"))
                .unwrap()
                .trim(),
            app.secret_key
        );

        // Refuses a folder that already has something in it.
        assert!(export(&pool, &app, &dest, false, false).await.is_err());

        let plain = tmp.path().join("export-db-only");
        let report = export(&pool, &app, &plain, false, false).await.unwrap();
        assert_eq!(report.files, None);
        assert!(!plain.join("data/.secret_key").exists());
        assert!(plain.join("db/irondrive.db").exists());
    }

    #[tokio::test]
    async fn export_has_every_blob_its_database_uses() {
        let tmp = tempfile::tempdir().unwrap();
        let app = test_app_config(tmp.path().to_str().unwrap());
        let pool = test_pool(&app).await;
        let objects = Path::new(&app.data_dir).join("blobs/objects/content/ab");
        std::fs::create_dir_all(&objects).unwrap();
        std::fs::write(objects.join("ab-used"), b"used").unwrap();
        // In use with its object; released without one (it may be gone).
        for (id, size, released) in [
            ("ab-used", 4, None),
            ("ab-gone", 9, Some("2000-01-01T00:00:00Z")),
        ] {
            sqlx::query(
                "INSERT INTO blobs (id, store, key, kind, owner_type, owner_id, size, sha256, released_at)
                 VALUES (?, 'local', ?, 'content', 'e2ee_library', 'lib', ?, '00', ?)",
            )
            .bind(id)
            .bind(format!("content/ab/{id}"))
            .bind(size)
            .bind(released)
            .execute(&pool)
            .await
            .unwrap();
        }
        let dest = tmp.path().join("export");
        let report = export(&pool, &app, &dest, true, false).await.unwrap();
        assert_eq!(report.files, Some(1));
        assert_eq!(
            std::fs::read(dest.join("data/blobs/objects/content/ab/ab-used")).unwrap(),
            b"used"
        );

        // The store isn't there (an unmounted volume): the export fails
        // instead of leaving out what the database refers to.
        std::fs::remove_dir_all(Path::new(&app.data_dir).join("blobs")).unwrap();
        let err = export(&pool, &app, &tmp.path().join("export-2"), true, false)
            .await
            .unwrap_err();
        assert!(err.to_string().contains("content/ab/ab-used"), "{err}");
        // A database-only export doesn't need it.
        export(&pool, &app, &tmp.path().join("export-3"), false, false)
            .await
            .unwrap();
    }
}
