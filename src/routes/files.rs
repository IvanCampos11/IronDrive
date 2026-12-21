//! ID-based file routes for the personal library.
//!
//! Same operations as the path-based `/api/v1/library/*` routes, addressed by
//! the permanent entry ID (see `services::entry_ids`) instead of a path. An
//! ID keeps pointing at the same entry after it is renamed or moved. The ID
//! of the library itself addresses its root folder.

use rocket::serde::json::Json;
use rocket::Route;
use rocket::State;
use serde::Deserialize;

use crate::config::AppConfig;
use crate::db::DbPool;
use crate::errors::AppError;
use crate::guards::SetupComplete;
use crate::models::library::PersonalLibrary;
use crate::routes::download::{stream_file, RangeHeader, StreamedDownload};
use crate::routes::library::{DeleteResponse, InfoResponse, ListResponse, RenameResponse};
use crate::services::entry_ids;
use crate::services::fs_service::{self, TargetKind};
use crate::services::trash_service;
use crate::services::unlock_state::UnlockState;

#[derive(Deserialize)]
pub struct MoveRequest {
    /// New name inside the destination folder. Defaults to the current name.
    pub name: Option<String>,
    /// ID of the destination folder (or of the library, for its root).
    /// Defaults to the current folder.
    pub parent_id: Option<String>,
}

async fn library_of(pool: &DbPool, user_id: &str) -> Result<PersonalLibrary, AppError> {
    PersonalLibrary::find_by_user(pool, user_id)
        .await?
        .ok_or(AppError::NotFound)
}

/// GET /api/v1/files/<id>?integrity=<bool>
#[get("/api/v1/files/<id>?<integrity>")]
pub async fn info(
    pool: &State<DbPool>,
    config: &State<AppConfig>,
    unlock_state: &State<UnlockState>,
    user: SetupComplete,
    id: &str,
    integrity: Option<bool>,
) -> Result<Json<InfoResponse>, AppError> {
    let lib = library_of(pool.inner(), &user.0.id).await?;
    let (path, _) = entry_ids::resolve(pool.inner(), TargetKind::Library, &lib.id, id).await?;
    let mut entry = fs_service::get_entry_info(
        config.inner(),
        unlock_state.inner(),
        &lib.id,
        &path,
        integrity.unwrap_or(false),
    )
    .await?;
    entry_ids::attach(
        pool.inner(),
        TargetKind::Library,
        &lib.id,
        std::slice::from_mut(&mut entry),
    )
    .await?;
    Ok(Json(InfoResponse { entry }))
}

/// GET /api/v1/files/<id>/list?integrity=<bool>
#[get("/api/v1/files/<id>/list?<integrity>")]
pub async fn list(
    pool: &State<DbPool>,
    config: &State<AppConfig>,
    unlock_state: &State<UnlockState>,
    user: SetupComplete,
    id: &str,
    integrity: Option<bool>,
) -> Result<Json<ListResponse>, AppError> {
    let lib = library_of(pool.inner(), &user.0.id).await?;
    let (path, is_dir) = entry_ids::resolve(pool.inner(), TargetKind::Library, &lib.id, id).await?;
    if !is_dir {
        return Err(AppError::BadRequest("Not a folder.".into()));
    }
    let mut entries = fs_service::list_directory(
        config.inner(),
        unlock_state.inner(),
        &lib.id,
        &path,
        integrity.unwrap_or(false),
    )
    .await?;
    entry_ids::attach(pool.inner(), TargetKind::Library, &lib.id, &mut entries).await?;
    Ok(Json(ListResponse { path, entries }))
}

/// GET /api/v1/files/<id>/download
#[get("/api/v1/files/<id>/download")]
pub async fn download(
    pool: &State<DbPool>,
    config: &State<AppConfig>,
    unlock_state: &State<UnlockState>,
    user: SetupComplete,
    range: RangeHeader,
    id: &str,
) -> Result<StreamedDownload, AppError> {
    let lib = library_of(pool.inner(), &user.0.id).await?;
    let (path, is_dir) = entry_ids::resolve(pool.inner(), TargetKind::Library, &lib.id, id).await?;
    if is_dir {
        return Err(AppError::BadRequest("Not a file.".into()));
    }
    stream_file(
        pool.inner(),
        config.inner(),
        unlock_state.inner(),
        TargetKind::Library,
        &lib.id,
        &path,
        &range,
    )
    .await
}

/// DELETE /api/v1/files/<id>?permanent=<bool>
#[delete("/api/v1/files/<id>?<permanent>")]
pub async fn delete(
    pool: &State<DbPool>,
    config: &State<AppConfig>,
    user: SetupComplete,
    id: &str,
    permanent: Option<bool>,
) -> Result<Json<DeleteResponse>, AppError> {
    let lib = library_of(pool.inner(), &user.0.id).await?;
    let (path, _) = entry_ids::resolve(pool.inner(), TargetKind::Library, &lib.id, id).await?;
    if path.is_empty() {
        return Err(AppError::Validation(
            "The library root can't be deleted.".into(),
        ));
    }
    if permanent.unwrap_or(false) {
        fs_service::delete_entry(pool.inner(), config.inner(), &lib.id, &path).await?;
        return Ok(Json(DeleteResponse {
            message: "Entry deleted permanently.".into(),
            trash_id: None,
        }));
    }
    let item = trash_service::move_to_trash(
        pool.inner(),
        config.inner(),
        TargetKind::Library,
        &lib.id,
        &path,
        Some(&user.0.id),
    )
    .await?;
    Ok(Json(DeleteResponse {
        message: "Moved to trash.".into(),
        trash_id: Some(item.id),
    }))
}

/// POST /api/v1/files/<id>/rename
///
/// Rename and/or move an entry. The ID stays the same.
#[post("/api/v1/files/<id>/rename", format = "json", data = "<body>")]
pub async fn rename(
    pool: &State<DbPool>,
    config: &State<AppConfig>,
    user: SetupComplete,
    id: &str,
    body: Json<MoveRequest>,
) -> Result<Json<RenameResponse>, AppError> {
    let lib = library_of(pool.inner(), &user.0.id).await?;
    let (old_path, _) = entry_ids::resolve(pool.inner(), TargetKind::Library, &lib.id, id).await?;
    if old_path.is_empty() {
        return Err(AppError::Validation(
            "The library root can't be renamed.".into(),
        ));
    }

    let name = match body.name.as_deref() {
        Some(n) => {
            let n = n.trim();
            if n.is_empty() || n == "." || n == ".." || n.contains('/') || n.contains('\\') {
                return Err(AppError::Validation("Invalid name.".into()));
            }
            n.to_string()
        }
        None => old_path
            .rsplit_once('/')
            .map_or(old_path.as_str(), |(_, last)| last)
            .to_string(),
    };
    let parent = match body.parent_id.as_deref() {
        Some(pid) => {
            let (p, is_dir) =
                entry_ids::resolve(pool.inner(), TargetKind::Library, &lib.id, pid).await?;
            if !is_dir {
                return Err(AppError::Validation("Destination is not a folder.".into()));
            }
            p
        }
        None => entry_ids::parent_of(&old_path).to_string(),
    };
    let new_path = if parent.is_empty() {
        name
    } else {
        format!("{parent}/{name}")
    };

    let result =
        fs_service::rename_entry(pool.inner(), config.inner(), &lib.id, &old_path, &new_path)
            .await?;
    Ok(Json(RenameResponse {
        old_path: result.old_path,
        new_path: result.new_path,
        message: "Entry renamed successfully.".into(),
    }))
}

pub fn routes() -> Vec<Route> {
    routes![info, list, download, delete, rename]
}
