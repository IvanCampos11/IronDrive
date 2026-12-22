//! Deleted spaces.
//!
//! Deleting a space only marks it (`spaces.deleted_at`). A deleted space is
//! hidden from lists, guards and file routes, but its folder, keys, envelopes
//! and grants stay, so it can be restored until the trash retention period
//! runs out. After that the trash job removes the row and the folder.
//!
//! Who may do what:
//! - delete: a space admin; for a group-owned space, the group's owner or a
//!   manager (not every member of the group).
//! - see, restore or delete forever: whoever deleted it, the owning user, or
//!   the owning group's owner or managers.

use std::path::{Path, PathBuf};

use serde::Serialize;
use sqlx::FromRow;
use tokio::fs;

use crate::config::AppConfig;
use crate::db::DbPool;
use crate::errors::AppError;
use crate::models::space::{Space, SpaceAccess};
use crate::services::trash_service;
use crate::services::unlock_state::UnlockState;

/// A deleted space as shown in the trash.
#[derive(Debug, Clone, FromRow, Serialize)]
pub struct DeletedSpace {
    pub id: String,
    pub name: String,
    pub owner_type: String,
    pub owner_id: String,
    pub encryption_mode: String,
    /// `YYYY-MM-DD HH:MM:SS`, UTC (same format as trash items).
    pub deleted_at: String,
    pub deleted_by: Option<String>,
    pub deleted_by_name: Option<String>,
}

/// Spaces `?1` may see in the trash. `?2` optionally narrows to one space.
const MANAGEABLE: &str = "
    SELECT s.id, s.name, s.owner_type, s.owner_id, s.encryption_mode,
           s.deleted_at, s.deleted_by, u.username AS deleted_by_name
    FROM spaces s
    LEFT JOIN users u ON u.id = s.deleted_by
    WHERE s.deleted_at IS NOT NULL
      AND (?2 IS NULL OR s.id = ?2)
      AND (s.deleted_by = ?1
           OR (s.owner_type = 'user' AND s.owner_id = ?1)
           OR (s.owner_type = 'group' AND EXISTS (
                SELECT 1 FROM group_members gm
                WHERE gm.group_id = s.owner_id AND gm.user_id = ?1
                  AND gm.role IN ('owner', 'manager'))))
    ORDER BY s.deleted_at DESC, s.name ASC";

/// Check that `user_id` may delete the space. `NotFound` if they can't see
/// it, `Forbidden` if they can but aren't allowed to delete it.
pub async fn check_can_delete(
    pool: &DbPool,
    user_id: &str,
    space_id: &str,
) -> Result<(), AppError> {
    let perm = SpaceAccess::resolve_user_permission(pool, user_id, space_id)
        .await?
        .ok_or(AppError::NotFound)?;
    if perm != "admin" {
        return Err(AppError::Forbidden);
    }
    let space = Space::find_by_id(pool, space_id)
        .await?
        .ok_or(AppError::NotFound)?;
    if space.owner_type == "group" && !is_group_manager(pool, &space.owner_id, user_id).await? {
        return Err(AppError::Forbidden);
    }
    Ok(())
}

/// Whether `user_id` may delete the space (for showing or hiding the button).
pub async fn can_delete(pool: &DbPool, user_id: &str, space_id: &str) -> bool {
    check_can_delete(pool, user_id, space_id).await.is_ok()
}

async fn is_group_manager(pool: &DbPool, group_id: &str, user_id: &str) -> Result<bool, AppError> {
    let role: Option<String> =
        sqlx::query_scalar("SELECT role FROM group_members WHERE group_id = ? AND user_id = ?")
            .bind(group_id)
            .bind(user_id)
            .fetch_optional(pool)
            .await?;
    Ok(matches!(role.as_deref(), Some("owner" | "manager")))
}

/// Move a space to the trash. Nothing on disk changes and no key is dropped.
/// Members who unlocked a password-protected space have to unlock it again
/// after a restore.
pub async fn delete(
    pool: &DbPool,
    unlock: &UnlockState,
    user_id: &str,
    space_id: &str,
) -> Result<(), AppError> {
    check_can_delete(pool, user_id, space_id).await?;
    let done = sqlx::query(
        "UPDATE spaces SET deleted_at = datetime('now'), deleted_by = ?
         WHERE id = ? AND deleted_at IS NULL",
    )
    .bind(user_id)
    .bind(space_id)
    .execute(pool)
    .await?;
    if done.rows_affected() == 0 {
        return Err(AppError::NotFound);
    }
    unlock.clear_space_unlocks(space_id);
    tracing::info!(space_id = %space_id, user_id = %user_id, "Space moved to trash");
    Ok(())
}

/// Deleted spaces `user_id` can restore, newest first.
pub async fn list_for_user(pool: &DbPool, user_id: &str) -> Result<Vec<DeletedSpace>, AppError> {
    Ok(sqlx::query_as::<_, DeletedSpace>(MANAGEABLE)
        .bind(user_id)
        .bind(None::<String>)
        .fetch_all(pool)
        .await?)
}

async fn find_manageable(
    pool: &DbPool,
    user_id: &str,
    space_id: &str,
) -> Result<DeletedSpace, AppError> {
    sqlx::query_as::<_, DeletedSpace>(MANAGEABLE)
        .bind(user_id)
        .bind(space_id)
        .fetch_optional(pool)
        .await?
        .ok_or(AppError::NotFound)
}

/// Bring a deleted space back as it was: files, members and protection.
pub async fn restore(
    pool: &DbPool,
    user_id: &str,
    space_id: &str,
) -> Result<DeletedSpace, AppError> {
    let space = find_manageable(pool, user_id, space_id).await?;
    let done = sqlx::query(
        "UPDATE spaces SET deleted_at = NULL, deleted_by = NULL
         WHERE id = ? AND deleted_at IS NOT NULL",
    )
    .bind(space_id)
    .execute(pool)
    .await?;
    if done.rows_affected() == 0 {
        return Err(AppError::NotFound);
    }
    tracing::info!(space_id = %space_id, user_id = %user_id, "Space restored from trash");
    Ok(space)
}

/// Remove a deleted space now, without waiting for the retention period.
pub async fn delete_forever(
    pool: &DbPool,
    config: &AppConfig,
    unlock: &UnlockState,
    user_id: &str,
    space_id: &str,
) -> Result<(), AppError> {
    find_manageable(pool, user_id, space_id).await?;
    if !purge_one(pool, config, unlock, space_id, None).await? {
        return Err(AppError::NotFound);
    }
    tracing::info!(space_id = %space_id, user_id = %user_id, "Deleted space removed for good");
    Ok(())
}

/// Remove spaces that have been deleted for longer than `retention_days`
/// (0 keeps them until someone deletes them for good). Returns how many were
/// removed.
pub async fn purge_expired(
    pool: &DbPool,
    config: &AppConfig,
    unlock: &UnlockState,
    retention_days: u64,
) -> Result<usize, AppError> {
    if retention_days == 0 {
        return Ok(0);
    }
    let expired: Vec<String> = sqlx::query_scalar(
        "SELECT id FROM spaces WHERE deleted_at IS NOT NULL AND deleted_at < datetime('now', ?)",
    )
    .bind(format!("-{retention_days} days"))
    .fetch_all(pool)
    .await?;
    let mut removed = 0;
    for id in expired {
        match purge_one(pool, config, unlock, &id, Some(retention_days)).await {
            Ok(true) => removed += 1,
            Ok(false) => {}
            Err(e) => tracing::error!(space_id = %id, error = %e, "Deleted spaces: purge failed"),
        }
    }
    Ok(removed)
}

/// Remove one deleted space: rows first, in one transaction that re-checks it
/// is still deleted (and old enough), then the folder. A space restored in the
/// meantime is left alone. Returns whether it was removed.
async fn purge_one(
    pool: &DbPool,
    config: &AppConfig,
    unlock: &UnlockState,
    space_id: &str,
    older_than_days: Option<u64>,
) -> Result<bool, AppError> {
    let dir = space_dir(config, space_id)?;
    let mut tx = pool.begin().await?;
    let done = match older_than_days {
        Some(days) => {
            sqlx::query(
                "DELETE FROM spaces WHERE id = ? AND deleted_at IS NOT NULL
                   AND deleted_at < datetime('now', ?)",
            )
            .bind(space_id)
            .bind(format!("-{days} days"))
            .execute(&mut *tx)
            .await?
        }
        None => {
            sqlx::query("DELETE FROM spaces WHERE id = ? AND deleted_at IS NOT NULL")
                .bind(space_id)
                .execute(&mut *tx)
                .await?
        }
    };
    if done.rows_affected() == 0 {
        return Ok(false);
    }
    trash_service::forget_space(&mut *tx, space_id).await?;
    tx.commit().await?;

    unlock.remove_space_key(space_id);
    unlock.clear_space_unlocks(space_id);
    match fs::remove_dir_all(&dir).await {
        Ok(()) => {}
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
        Err(e) => tracing::warn!(
            space_id = %space_id,
            path = %dir.display(),
            error = %e,
            "Deleted space: rows removed but the folder could not be"
        ),
    }
    Ok(true)
}

/// `<data_dir>/spaces/<id>`, only for a well-formed space ID.
fn space_dir(config: &AppConfig, space_id: &str) -> Result<PathBuf, AppError> {
    uuid::Uuid::parse_str(space_id)
        .map_err(|_| AppError::Internal(format!("Unexpected space id {space_id:?}")))?;
    Ok(Path::new(&config.data_dir).join("spaces").join(space_id))
}
