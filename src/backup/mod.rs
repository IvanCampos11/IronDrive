//! Database backups.
//!
//! - [`run`]: snapshot the database (`VACUUM INTO`), check the snapshot with
//!   `PRAGMA integrity_check`, encrypt it into
//!   `<backup dir>/irondrive-YYYYMMDD-HHMMSS.db.enc` and keep the newest
//!   `IRONDRIVE_BACKUP_KEEP`. Used by the admin page and `irondrive backup`.
//! - [`export`]: `irondrive backup <dir>`, a plain copy laid out like the
//!   server's volumes (`db/irondrive.db`, optionally `data/`).
//! - [`upgrade`]: a plain snapshot before new migrations run.
//!
//! The database holds every wrapped key (master key envelope, account key
//! pairs, library and space keys) but no file contents. File contents live
//! in `data/libraries` and `data/spaces`, already encrypted; they aren't
//! copied by scheduled backups. `IRONDRIVE_SECRET_KEY` is never written into
//! a backup unless an export asks for it.

pub mod archive;
pub mod cli;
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

/// Backup settings, from `IRONDRIVE_BACKUP_*` environment variables.
#[derive(Clone)]
pub struct BackupConfig {
    /// Where archives and pre-upgrade snapshots are written.
    pub dir: PathBuf,
    /// Archives to keep; 0 keeps all.
    pub keep: usize,
    /// Encrypt archives with this instead of the server secret key.
    pub passphrase: Option<String>,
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
            .finish()
    }
}

impl BackupConfig {
    pub fn from_env(app: &AppConfig) -> Self {
        let var = |key: &str| {
            std::env::var(key)
                .ok()
                .map(|v| v.trim().to_string())
                .filter(|v| !v.is_empty())
        };
        let parse = |key: &str, default: usize| match var(key) {
            Some(v) => v
                .parse()
                .unwrap_or_else(|e| panic!("{key} is set but could not be parsed: {e}")),
            None => default,
        };
        Self {
            dir: var("IRONDRIVE_BACKUP_DIR")
                .map(PathBuf::from)
                .unwrap_or_else(|| Path::new(&app.db_dir).join("backups")),
            keep: parse("IRONDRIVE_BACKUP_KEEP", 7),
            passphrase: std::env::var("IRONDRIVE_BACKUP_PASSPHRASE")
                .ok()
                .filter(|p| !p.is_empty()),
        }
    }

    #[cfg(test)]
    pub fn for_tests(dir: PathBuf) -> Self {
        Self {
            dir,
            keep: 7,
            passphrase: None,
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
}

/// A finished backup.
#[derive(Debug)]
pub struct Archive {
    pub path: PathBuf,
    pub size_bytes: u64,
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
pub async fn run(
    pool: &DbPool,
    app: &AppConfig,
    config: &BackupConfig,
) -> Result<Archive, BackupError> {
    if RUNNING.swap(true, Ordering::SeqCst) {
        return Err(BackupError::AlreadyRunning);
    }
    let _guard = RunGuard;

    let result = run_inner(pool, app, config).await;
    let status = match &result {
        Ok(archive) => BackupStatus {
            at: Utc::now(),
            ok: true,
            detail: file_name(&archive.path),
            size_bytes: Some(archive.size_bytes),
        },
        Err(e) => BackupStatus {
            at: Utc::now(),
            ok: false,
            detail: e.to_string(),
            size_bytes: None,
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
    if let Err(e) = save_status(pool, &status).await {
        tracing::warn!(error = %e, "Could not record the backup result");
    }
    result
}

async fn run_inner(
    pool: &DbPool,
    app: &AppConfig,
    config: &BackupConfig,
) -> Result<Archive, BackupError> {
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
        Ok::<_, BackupError>(())
    }
    .await;
    let _ = tokio::fs::remove_file(&snapshot).await;
    if result.is_err() {
        let _ = tokio::fs::remove_file(&part).await;
    }
    result?;

    let size_bytes = tokio::fs::metadata(&dest).await?.len();
    if let Err(e) = prune(&config.dir, ARCHIVE_PREFIX, ARCHIVE_SUFFIX, config.keep).await {
        tracing::warn!(error = %e, "Could not remove old backups");
    }
    Ok(Archive {
        path: dest,
        size_bytes,
    })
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
    if keep == 0 {
        return Ok(Vec::new());
    }
    let mut removed = Vec::new();
    for name in list_matching(dir, prefix, suffix)
        .await?
        .into_iter()
        .skip(keep)
    {
        tokio::fs::remove_file(dir.join(&name)).await?;
        removed.push(name);
    }
    Ok(removed)
}

/// The last recorded backup outcome, if any.
pub async fn last_status(pool: &DbPool) -> Option<BackupStatus> {
    let value: Option<Vec<u8>> =
        sqlx::query_scalar("SELECT value FROM server_config WHERE key = ?")
            .bind(STATUS_KEY)
            .fetch_optional(pool)
            .await
            .ok()
            .flatten();
    value.and_then(|v| serde_json::from_slice(&v).ok())
}

async fn save_status(pool: &DbPool, status: &BackupStatus) -> Result<(), BackupError> {
    let json = serde_json::to_vec(status).map_err(|e| BackupError::Failed(e.to_string()))?;
    sqlx::query(
        "INSERT INTO server_config (key, value) VALUES (?, ?)
         ON CONFLICT (key) DO UPDATE SET value = excluded.value",
    )
    .bind(STATUS_KEY)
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
    if with_files {
        let mut copied = 0;
        for sub in ["libraries", "spaces"] {
            let from = Path::new(&app.data_dir).join(sub);
            let to = dest.join("data").join(sub);
            copied += tokio::task::spawn_blocking(move || copy_tree(&from, &to))
                .await
                .map_err(|e| BackupError::Failed(e.to_string()))??;
        }
        report.files = Some(copied);
    }

    report.database = dest.join("db").join("irondrive.db");
    snapshot_to(pool, &report.database).await?;

    if with_secret_key {
        let path = dest.join("data").join(".secret_key");
        tokio::fs::write(&path, format!("{}\n", app.secret_key.trim())).await?;
        restrict_permissions(&path).await;
        report.secret_key = true;
    }
    Ok(report)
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
    fn is_archive_name(name: &str) -> bool {
        name.starts_with(ARCHIVE_PREFIX) && name.ends_with(ARCHIVE_SUFFIX)
    }

    pub(crate) static RUN_LOCK: tokio::sync::Mutex<()> = tokio::sync::Mutex::const_new(());

    fn backup_config(dir: &Path, keep: usize, passphrase: Option<&str>) -> BackupConfig {
        BackupConfig {
            dir: dir.join("backups"),
            keep,
            passphrase: passphrase.map(str::to_string),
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
}
