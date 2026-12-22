//! Uploading over an existing file keeps the old one in the trash.
//!
//! Until file versions exist (#52), replacing a file would otherwise discard
//! its old content. Before the new file is written, the old one is
//! hard-linked into the trash as `name (replaced YYYY-MM-DD HH.MM).ext` (a
//! copy if the filesystem can't link). The upload's atomic rename then
//! swaps the new content in at the original path while the trash keeps the
//! old bytes. If the upload fails, the original file is still in place and the
//! trash entry is dropped again.
//!
//! The trashed copy is an ordinary trash item: it can be restored (next to the
//! new file), counts toward storage, and is purged after the retention period.

use std::future::Future;
use std::path::Path;

use tokio::fs;
use uuid::Uuid;

use crate::config::AppConfig;
use crate::db::DbPool;
use crate::errors::AppError;
use crate::services::fingerprints;
use crate::services::fs_service::{self, TargetKind, UploadResult};
use crate::services::trash_service::{self, TrashItem};

/// Longest file name most filesystems accept, in bytes.
const MAX_NAME_BYTES: usize = 255;

/// Run `write` (an upload to `user_path`), keeping any file it replaces in
/// the trash. Returns `write`'s result unchanged. After a successful write
/// the file's fingerprint is recorded (see `fingerprints`).
pub async fn replacing<F>(
    pool: &DbPool,
    config: &AppConfig,
    kind: TargetKind,
    target_id: &str,
    user_path: &str,
    replaced_by: Option<&str>,
    write: F,
) -> Result<UploadResult, AppError>
where
    F: Future<Output = Result<UploadResult, AppError>>,
{
    let kept = keep(pool, config, kind, target_id, user_path, replaced_by).await?;
    let result = write.await;
    if let (Err(_), Some(item)) = (&result, &kept) {
        // Nothing was replaced: the old file is still at `user_path`, so the
        // extra link in the trash goes again.
        let root = fs_service::root_of(config, kind, target_id);
        let _ = fs::remove_dir_all(trash_service::item_dir(&root, &item.id)).await;
        if let Err(e) = trash_service::forget(pool, &item.id).await {
            tracing::warn!(trash_id = %item.id, error = %e, "Failed to drop unused replaced-file copy");
        }
    }
    if let Ok(upload) = &result {
        fingerprints::written(
            pool,
            config,
            kind,
            target_id,
            &upload.path,
            &upload.checksum_sha256,
        )
        .await;
    }
    result
}

/// `report.pdf` → `report (replaced 2026-12-22 14.05).pdf`, kept within the
/// file name length limit.
pub fn replaced_name(name: &str, stamp: &str) -> String {
    let (stem, ext) = match name.rfind('.') {
        Some(i) if i > 0 => (&name[..i], &name[i..]),
        _ => (name, ""),
    };
    let suffix = format!(" (replaced {stamp})");
    let room = MAX_NAME_BYTES.saturating_sub(suffix.len() + ext.len());
    let mut cut = stem.len().min(room);
    while !stem.is_char_boundary(cut) {
        cut -= 1;
    }
    format!("{}{suffix}{ext}", &stem[..cut])
}

/// Put a second link to the file at `user_path` into the trash. `None` if
/// there is no regular file there (new upload, or a folder: the upload itself
/// reports that conflict).
async fn keep(
    pool: &DbPool,
    config: &AppConfig,
    kind: TargetKind,
    target_id: &str,
    user_path: &str,
    replaced_by: Option<&str>,
) -> Result<Option<TrashItem>, AppError> {
    if user_path.is_empty() {
        return Ok(None);
    }
    let root = fs_service::root_of(config, kind, target_id);
    let Ok(source) = fs_service::safe_join_async(root.clone(), user_path.to_string()).await else {
        // Let the upload report the bad path.
        return Ok(None);
    };
    let meta = match fs::symlink_metadata(&source).await {
        Ok(m) if m.is_file() => m,
        _ => return Ok(None),
    };
    let name = source
        .file_name()
        .map(|n| n.to_string_lossy().to_string())
        .ok_or_else(|| AppError::Internal("Entry has no name".into()))?;
    let stamp = chrono::Utc::now().format("%Y-%m-%d %H.%M").to_string();
    let kept_name = replaced_name(&name, &stamp);
    let user_path = user_path.replace('\\', "/");
    let original_path = match user_path.rsplit_once('/') {
        Some((parent, _)) => format!("{parent}/{kept_name}"),
        None => kept_name.clone(),
    };

    let id = Uuid::new_v4().to_string();
    let item = trash_service::record(
        pool,
        &id,
        kind,
        target_id,
        &original_path,
        meta.len(),
        replaced_by,
    )
    .await?;

    let dir = trash_service::item_dir(&root, &id);
    if let Err(e) = link_or_copy(&source, &dir, &kept_name).await {
        let _ = fs::remove_dir_all(&dir).await;
        let _ = trash_service::forget(pool, &id).await;
        return Err(AppError::Internal(format!(
            "Failed to keep the replaced file in the trash: {e}"
        )));
    }
    tracing::info!(target_id, path = %user_path, trash_id = %id, "Kept replaced file in trash");
    Ok(Some(item))
}

async fn link_or_copy(source: &Path, dir: &Path, name: &str) -> std::io::Result<()> {
    fs::create_dir_all(dir).await?;
    let dest = dir.join(name);
    if fs::hard_link(source, &dest).await.is_err() {
        fs::copy(source, &dest).await?;
        fs::File::open(&dest).await?.sync_all().await?;
    }
    fs::File::open(dir).await?.sync_all().await?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::replaced_name;

    #[test]
    fn names_keep_the_extension_last() {
        let s = "2026-12-22 14.05";
        assert_eq!(
            replaced_name("report.pdf", s),
            "report (replaced 2026-12-22 14.05).pdf"
        );
        assert_eq!(
            replaced_name("archive.tar.gz", s),
            "archive.tar (replaced 2026-12-22 14.05).gz"
        );
        assert_eq!(replaced_name(".env", s), ".env (replaced 2026-12-22 14.05)");
        assert_eq!(
            replaced_name("notes", s),
            "notes (replaced 2026-12-22 14.05)"
        );
    }

    #[test]
    fn long_names_are_shortened_on_a_char_boundary() {
        let long = format!("{}.txt", "é".repeat(200));
        let out = replaced_name(&long, "2026-12-22 14.05");
        assert!(out.len() <= 255, "{}", out.len());
        assert!(out.ends_with(" (replaced 2026-12-22 14.05).txt"));
    }
}
