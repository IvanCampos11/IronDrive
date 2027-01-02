//! `irondrive backup …` commands.
//!
//! They read the same environment (and `.env`) as the server, open the
//! existing database without migrating it, and never create a secret key.
//! Settings saved from the admin page apply when the database is there.
//! Safe to run next to a running server (`docker exec <container> irondrive
//! backup`): SQLite snapshots don't block it.

use std::path::{Path, PathBuf};

use sqlx::sqlite::{SqliteConnectOptions, SqlitePoolOptions};

use super::{archive, settings, BackupConfig};
use crate::config::AppConfig;
use crate::db::DbPool;

pub const USAGE: &str = "\
Usage:
  irondrive                          Start the server
  irondrive backup                   Write an encrypted database backup to
                                     IRONDRIVE_BACKUP_DIR now (and copy it to
                                     the bucket set on the admin page or in
                                     IRONDRIVE_BACKUP_S3_*)
  irondrive backup <dir> [--with-files] [--with-secret-key]
                                     Export a plain copy into a new or empty
                                     folder: db/irondrive.db, and with
                                     --with-files the encrypted files under
                                     data/; --with-secret-key adds
                                     data/.secret_key
  irondrive backup files [--take-over]
                                     Copy the files, and the database, to the
                                     bucket; only what's new is uploaded.
                                     --take-over claims a bucket folder another
                                     installation wrote to (after a restore)
  irondrive backup sets              List the file backup sets in the bucket
  irondrive backup restore <latest|set> <dir>
                                     Restore a set (database and files) into
                                     a new or empty folder; run it again to
                                     continue one that stopped
  irondrive backup remote            List the archives in the bucket
  irondrive backup fetch <archive|latest> [<dir>]
                                     Download an archive from the bucket
                                     (still encrypted) into <dir>, default
                                     the current folder
  irondrive backup decrypt <archive> <output.db>
                                     Decrypt a backup archive (needs the key
                                     it was made with) and check the result
  irondrive help                     Show this help

See docs/RESTORE.md.";

/// Run a command-line invocation (`args` without the program name).
/// Returns the process exit code.
pub async fn main(args: &[String]) -> i32 {
    let args: Vec<&str> = args.iter().map(String::as_str).collect();
    let result = match args.as_slice() {
        ["help" | "--help" | "-h"] => {
            println!("{USAGE}");
            return 0;
        }
        ["--version" | "-V"] => {
            println!("irondrive {}", env!("CARGO_PKG_VERSION"));
            return 0;
        }
        ["backup"] => backup_now().await,
        ["backup", "files"] => backup_files(false).await,
        ["backup", "files", "--take-over"] => backup_files(true).await,
        ["backup", "files", ..] => Err("usage: irondrive backup files [--take-over]".into()),
        ["backup", "sets"] => list_sets().await,
        ["backup", "restore", set, dir] => restore(set, Path::new(dir)).await,
        ["backup", "sets" | "restore", ..] => {
            Err("usage: irondrive backup sets | irondrive backup restore <latest|set> <dir>".into())
        }
        ["backup", "decrypt", archive, output] => {
            decrypt(Path::new(archive), Path::new(output)).await
        }
        ["backup", "remote"] => list_remote().await,
        ["backup", "fetch", name] => fetch(name, Path::new(".")).await,
        ["backup", "fetch", name, dir] => fetch(name, Path::new(dir)).await,
        ["backup", "remote" | "fetch", ..] => Err(
            "usage: irondrive backup remote | irondrive backup fetch <archive|latest> [<dir>]"
                .into(),
        ),
        ["backup", "decrypt", ..] => {
            Err("usage: irondrive backup decrypt <archive> <output.db>".into())
        }
        ["backup", rest @ ..] => match parse_export(rest) {
            Ok((dir, with_files, with_key)) => export(&dir, with_files, with_key).await,
            Err(e) => Err(e),
        },
        _ => Err(format!("unknown command\n\n{USAGE}")),
    };
    match result {
        Ok(()) => 0,
        Err(e) => {
            eprintln!("error: {e}");
            1
        }
    }
}

fn parse_export(args: &[&str]) -> Result<(PathBuf, bool, bool), String> {
    let (mut dir, mut with_files, mut with_key) = (None, false, false);
    for arg in args {
        match *arg {
            "--with-files" => with_files = true,
            "--with-secret-key" => with_key = true,
            flag if flag.starts_with("--") => return Err(format!("unknown option {flag}")),
            path if dir.is_none() => dir = Some(PathBuf::from(path)),
            _ => return Err("only one folder can be given".into()),
        }
    }
    let dir = dir.ok_or("give a folder to export to")?;
    Ok((dir, with_files, with_key))
}

/// Open the existing database without creating or migrating it.
async fn open_existing(app: &AppConfig) -> Result<DbPool, String> {
    let path = Path::new(&app.db_dir).join("irondrive.db");
    if !path.is_file() {
        return Err(format!(
            "no database at {} (set IRONDRIVE_DB_DIR)",
            path.display()
        ));
    }
    let options = SqliteConnectOptions::new()
        .filename(&path)
        .create_if_missing(false)
        .busy_timeout(std::time::Duration::from_secs(10));
    SqlitePoolOptions::new()
        .max_connections(1)
        .connect_with(options)
        .await
        .map_err(|e| format!("could not open {}: {e}", path.display()))
}

async fn backup_now() -> Result<(), String> {
    let app = AppConfig::from_env_without_generating();
    let config = BackupConfig::from_env(&app);
    let pool = open_existing(&app).await?;
    let result = super::run(&pool, &app, &config).await;
    pool.close().await;
    let archive = result.map_err(|e| e.to_string())?;
    println!(
        "Wrote {} ({}), encrypted with {}.",
        archive.path.display(),
        crate::utils::format_bytes(archive.size_bytes),
        config.archive_keys(&app).describe()
    );
    match archive.offsite {
        Some(offsite) if offsite.ok => {
            println!("Copied to {}.", offsite.detail);
            Ok(())
        }
        Some(offsite) => Err(format!("off-site {}", offsite.detail)),
        None => Ok(()),
    }
}

async fn backup_files(take_over: bool) -> Result<(), String> {
    let app = AppConfig::from_env_without_generating();
    let config = BackupConfig::from_env(&app);
    let pool = open_existing(&app).await?;
    let effective = settings::effective(&pool, &app, &config).await;
    // Files never go to a bucket other than the one that was chosen.
    let result = match effective.problem {
        Some(problem) => Err(problem),
        None => super::files::make_set(&pool, &app, &effective.config, take_over)
            .await
            .map_err(|e| e.to_string()),
    };
    pool.close().await;
    let report = result?;
    println!(
        "Wrote {}: {} files ({}), uploaded {} new ({}).",
        report.set,
        report.files,
        crate::utils::format_bytes(report.bytes),
        report.uploaded,
        crate::utils::format_bytes(report.uploaded_bytes),
    );
    if !report.skipped.is_empty() {
        let earlier = report
            .skipped
            .iter()
            .filter(|s| s.kept_earlier_copy)
            .count();
        eprintln!(
            "warning: {} files couldn't be backed up as they are ({earlier} of them are in the \
             set as an earlier copy):",
            report.skipped.len()
        );
        // The folder is enough to find them; names stay out of cron logs.
        let mut folders = std::collections::BTreeMap::new();
        for skipped in &report.skipped {
            let folder: Vec<&str> = skipped.path.split('/').take(2).collect();
            *folders
                .entry((folder.join("/"), skipped.reason.as_str()))
                .or_insert(0usize) += 1;
        }
        for ((folder, reason), count) in folders {
            eprintln!("  {folder}: {count}, {reason}");
        }
        eprintln!("Run a data check from the admin page to see which files are damaged.");
    }
    Ok(())
}

async fn list_sets() -> Result<(), String> {
    let config = bucket_config().await?;
    let sets = super::files::restore::list_sets(&config)
        .await
        .map_err(|e| e.to_string())?;
    if sets.is_empty() {
        println!("No file backup sets in {}.", config.describe());
    }
    for set in sets {
        println!("{set}");
    }
    Ok(())
}

async fn restore(set: &str, dir: &Path) -> Result<(), String> {
    let config = bucket_config().await?;
    let app = AppConfig::from_env_without_generating();
    let keys = BackupConfig::from_env(&app).archive_keys(&app);
    let restored = super::files::restore::restore(&config, keys, set, dir)
        .await
        .map_err(|e| e.to_string())?;
    println!(
        "Restored {} into {}: the database and {} files ({}).",
        restored.set,
        dir.display(),
        restored.files,
        crate::utils::format_bytes(restored.bytes),
    );
    println!("The secret key isn't part of a set. Next: docs/RESTORE.md, \"Configure\".");
    if restored.problems.is_empty() {
        return Ok(());
    }
    for (path, why) in &restored.problems {
        eprintln!("  {path}: {why}");
    }
    Err(format!(
        "{} paths above are missing or not as they were on the server",
        restored.problems.len()
    ))
}

/// The bucket saved from the admin page, or else the environment's. Without
/// a database (rebuilding a lost server) only the environment is there.
async fn bucket_config() -> Result<super::s3::S3Config, String> {
    let app = AppConfig::from_env_without_generating();
    let mut config = BackupConfig::from_env(&app);
    if Path::new(&app.db_dir).join("irondrive.db").is_file() {
        match open_existing(&app).await {
            Ok(pool) => {
                let effective = settings::effective(&pool, &app, &config).await;
                pool.close().await;
                if let Some(problem) = &effective.problem {
                    eprintln!("warning: {problem}");
                }
                config = effective.config;
            }
            Err(e) => eprintln!("warning: {e}; using the environment's settings"),
        }
    }
    config
        .s3
        .ok_or_else(|| "no bucket configured (set IRONDRIVE_BACKUP_S3_BUCKET and friends)".into())
}

async fn remote_archives(config: &super::s3::S3Config) -> Result<Vec<String>, String> {
    let config = config.clone();
    let names = tokio::task::spawn_blocking(move || {
        use super::s3::Store;
        super::s3::Bucket::new(&config).list()
    })
    .await
    .map_err(|e| e.to_string())?
    .map_err(|e| format!("could not list the bucket: {e}"))?;
    Ok(super::newest_first(names))
}

async fn list_remote() -> Result<(), String> {
    let config = bucket_config().await?;
    let names = remote_archives(&config).await?;
    if names.is_empty() {
        println!("No archives in {}.", config.describe());
    }
    for name in names {
        println!("{name}");
    }
    Ok(())
}

async fn fetch(name: &str, dir: &Path) -> Result<(), String> {
    let config = bucket_config().await?;
    let name = if name == "latest" {
        remote_archives(&config)
            .await?
            .into_iter()
            .next()
            .ok_or_else(|| format!("no archives in {}", config.describe()))?
    } else {
        name.to_string()
    };
    if name.contains(['/', '\\']) || !super::is_archive_name(&name) {
        return Err(format!(
            "{name} is not an archive name (irondrive-YYYYMMDD-HHMMSS.db.enc)"
        ));
    }
    let dest = dir.join(&name);
    if dest.exists() {
        return Err(format!("{} already exists", dest.display()));
    }
    let (bucket, key, path) = (config.clone(), name.clone(), dest.clone());
    tokio::task::spawn_blocking(move || {
        use super::s3::Store;
        super::s3::Bucket::new(&bucket).get_file(&key, &path)
    })
    .await
    .map_err(|e| e.to_string())?
    .map_err(|e| format!("could not download {name}: {e}"))?;
    println!(
        "Downloaded {} (still encrypted). Next: irondrive backup decrypt {} irondrive.db",
        dest.display(),
        dest.display()
    );
    Ok(())
}

async fn export(dir: &Path, with_files: bool, with_key: bool) -> Result<(), String> {
    let app = AppConfig::from_env_without_generating();
    let pool = open_existing(&app).await?;
    let result = super::export(&pool, &app, dir, with_files, with_key).await;
    pool.close().await;
    let report = result.map_err(|e| e.to_string())?;
    println!("Database: {}", report.database.display());
    match report.files {
        Some(n) => println!(
            "Files: {n} encrypted files under {}",
            dir.join("data").display()
        ),
        None => println!(
            "Files: not copied. Copy {0}/libraries, {0}/spaces and {0}/blobs separately, or use --with-files.",
            app.data_dir
        ),
    }
    if report.secret_key {
        println!(
            "Secret key: {}. Anyone with this folder can read every server-tier file.",
            dir.join("data/.secret_key").display()
        );
    } else {
        println!("Secret key: not included. Keep IRONDRIVE_SECRET_KEY safe separately.");
    }
    Ok(())
}

async fn decrypt(archive_path: &Path, output: &Path) -> Result<(), String> {
    if output.exists() {
        return Err(format!("{} already exists", output.display()));
    }
    let app = AppConfig::from_env_without_generating();
    let keys = BackupConfig::from_env(&app).archive_keys(&app);
    let (src, dest) = (archive_path.to_path_buf(), output.to_path_buf());
    tokio::task::spawn_blocking(move || archive::decrypt_file(&src, &dest, &keys))
        .await
        .map_err(|e| e.to_string())?
        .map_err(|e| e.to_string())?;
    super::integrity_check(output)
        .await
        .map_err(|e| format!("decrypted, but {e}"))?;
    println!(
        "Decrypted to {}; SQLite integrity check passed. See docs/RESTORE.md for the next steps.",
        output.display()
    );
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn export_arguments() {
        assert_eq!(
            parse_export(&["out", "--with-files"]).unwrap(),
            (PathBuf::from("out"), true, false)
        );
        assert_eq!(
            parse_export(&["--with-secret-key", "out"]).unwrap(),
            (PathBuf::from("out"), false, true)
        );
        assert!(parse_export(&[]).is_err());
        assert!(parse_export(&["a", "b"]).is_err());
        assert!(parse_export(&["a", "--everything"]).is_err());
    }
}
