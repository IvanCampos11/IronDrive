//! File operations on a located entry, in a library or a space.
//!
//! `fs_service` has separate functions for libraries and spaces; the
//! ID-based routes pick the right one here so the handlers stay the same for
//! both.

use crate::config::AppConfig;
use crate::db::DbPool;
use crate::errors::AppError;
use crate::services::fs_service::{self, FsEntry, RenameResult, TargetKind, UploadResult};
use crate::services::unlock_state::UnlockState;

pub async fn list(
    config: &AppConfig,
    unlock: &UnlockState,
    kind: TargetKind,
    target_id: &str,
    path: &str,
    integrity: bool,
) -> Result<Vec<FsEntry>, AppError> {
    match kind {
        TargetKind::Library => {
            fs_service::list_directory(config, unlock, target_id, path, integrity).await
        }
        TargetKind::Space => {
            fs_service::list_space_directory(config, unlock, target_id, path, integrity).await
        }
    }
}

pub async fn info(
    config: &AppConfig,
    unlock: &UnlockState,
    kind: TargetKind,
    target_id: &str,
    path: &str,
    integrity: bool,
) -> Result<FsEntry, AppError> {
    match kind {
        TargetKind::Library => {
            fs_service::get_entry_info(config, unlock, target_id, path, integrity).await
        }
        TargetKind::Space => {
            fs_service::get_space_entry_info(config, unlock, target_id, path, integrity).await
        }
    }
}

pub async fn mkdir(
    config: &AppConfig,
    kind: TargetKind,
    target_id: &str,
    path: &str,
) -> Result<String, AppError> {
    match kind {
        TargetKind::Library => fs_service::create_directory(config, target_id, path).await,
        TargetKind::Space => fs_service::create_space_directory(config, target_id, path).await,
    }
}

pub async fn upload(
    config: &AppConfig,
    unlock: &UnlockState,
    kind: TargetKind,
    target_id: &str,
    path: &str,
    data: Vec<u8>,
    verify: bool,
) -> Result<UploadResult, AppError> {
    match kind {
        TargetKind::Library => {
            fs_service::upload_file_owned(config, unlock, target_id, path, data, verify).await
        }
        TargetKind::Space => {
            fs_service::upload_space_file_owned(config, unlock, target_id, path, data, verify).await
        }
    }
}

pub async fn delete(
    pool: &DbPool,
    config: &AppConfig,
    kind: TargetKind,
    target_id: &str,
    path: &str,
) -> Result<(), AppError> {
    match kind {
        TargetKind::Library => fs_service::delete_entry(pool, config, target_id, path).await,
        TargetKind::Space => fs_service::delete_space_entry(pool, config, target_id, path).await,
    }
}

pub async fn rename(
    pool: &DbPool,
    config: &AppConfig,
    kind: TargetKind,
    target_id: &str,
    old_path: &str,
    new_path: &str,
) -> Result<RenameResult, AppError> {
    match kind {
        TargetKind::Library => {
            fs_service::rename_entry(pool, config, target_id, old_path, new_path).await
        }
        TargetKind::Space => {
            fs_service::rename_space_entry(pool, config, target_id, old_path, new_path).await
        }
    }
}
