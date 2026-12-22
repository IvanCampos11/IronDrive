//! ID-based file routes for the personal library and spaces.
//!
//! Same operations as the path-based `/api/v1/library/*` and
//! `/api/v1/spaces/<id>/files/*` routes, addressed by the permanent entry ID
//! (see `services::entry_ids`) instead of a path. An ID keeps pointing at the
//! same entry after it is renamed or moved. The ID of the library or of a
//! space addresses its root folder. Writes are in `files/write.rs`.

pub(crate) mod access;
mod ops;
mod write;

use rocket::serde::json::Json;
use rocket::Route;
use rocket::State;
use serde::Deserialize;

use crate::config::AppConfig;
use crate::db::DbPool;
use crate::errors::AppError;
use crate::guards::conditions_guard::WriteConditions;
use crate::guards::space_guard::SpaceNeed;
use crate::guards::SetupComplete;
use crate::routes::download::{stream_file, RangeHeader, StreamedDownload};
use crate::routes::library::{DeleteResponse, InfoResponse, ListResponse, RenameResponse};
use crate::services::entry_ids;
use crate::services::fingerprints;
use crate::services::unlock_state::UnlockState;
use crate::services::{conditions, trash_service};

use access::{locate, locate_folder, valid_name};

#[derive(Deserialize)]
pub struct MoveRequest {
    /// New name inside the destination folder. Defaults to the current name.
    pub name: Option<String>,
    /// ID of the destination folder (or of the library or space, for its
    /// root). Defaults to the current folder.
    pub parent_id: Option<String>,
}

/// GET /api/v1/files/<id>?integrity=<bool>&hash=<bool>
///
/// `hash=true` computes a file's `content_sha256` if it isn't known yet
/// (this decrypts the whole file once).
#[get("/api/v1/files/<id>?<integrity>&<hash>")]
#[allow(clippy::too_many_arguments)]
pub async fn info(
    pool: &State<DbPool>,
    config: &State<AppConfig>,
    unlock_state: &State<UnlockState>,
    user: SetupComplete,
    id: &str,
    integrity: Option<bool>,
    hash: Option<bool>,
) -> Result<Json<InfoResponse>, AppError> {
    let at = locate(pool, unlock_state, &user.0.id, id, SpaceNeed::Read).await?;
    let mut entry = ops::info(
        config,
        unlock_state,
        at.kind,
        &at.target_id,
        &at.path,
        integrity.unwrap_or(false),
    )
    .await?;
    fingerprints::describe(
        pool,
        config,
        at.kind,
        &at.target_id,
        std::slice::from_mut(&mut entry),
    )
    .await?;
    if hash.unwrap_or(false) {
        fingerprints::hash_now(
            pool,
            config,
            unlock_state,
            at.kind,
            &at.target_id,
            &mut entry,
        )
        .await?;
    }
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
    let at = locate(pool, unlock_state, &user.0.id, id, SpaceNeed::Read).await?;
    if !at.is_dir {
        return Err(AppError::BadRequest("Not a folder.".into()));
    }
    let mut entries = ops::list(
        config,
        unlock_state,
        at.kind,
        &at.target_id,
        &at.path,
        integrity.unwrap_or(false),
    )
    .await?;
    fingerprints::describe(pool, config, at.kind, &at.target_id, &mut entries).await?;
    Ok(Json(ListResponse {
        path: at.path,
        entries,
    }))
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
    let at = locate(pool, unlock_state, &user.0.id, id, SpaceNeed::Read).await?;
    if at.is_dir {
        return Err(AppError::BadRequest("Not a file.".into()));
    }
    stream_file(
        pool.inner(),
        config.inner(),
        unlock_state.inner(),
        at.kind,
        &at.target_id,
        &at.path,
        &range,
    )
    .await
}

/// DELETE /api/v1/files/<id>?permanent=<bool>
#[delete("/api/v1/files/<id>?<permanent>")]
pub async fn delete(
    pool: &State<DbPool>,
    config: &State<AppConfig>,
    unlock_state: &State<UnlockState>,
    user: SetupComplete,
    cond: WriteConditions,
    id: &str,
    permanent: Option<bool>,
) -> Result<Json<DeleteResponse>, AppError> {
    let at = locate(pool, unlock_state, &user.0.id, id, SpaceNeed::Write).await?;
    if at.is_root() {
        return Err(AppError::Validation(
            "The root folder can't be deleted.".into(),
        ));
    }
    if permanent.unwrap_or(false) {
        if !at.may_delete_permanently() {
            return Err(AppError::Forbidden);
        }
        let delete = ops::delete(pool, config, at.kind, &at.target_id, &at.path);
        conditions::guarded(
            pool,
            config,
            at.kind,
            &at.target_id,
            &at.path,
            &cond.0,
            delete,
        )
        .await?;
        return Ok(Json(DeleteResponse {
            message: "Entry deleted permanently.".into(),
            trash_id: None,
        }));
    }
    let trash = trash_service::move_to_trash(
        pool.inner(),
        config.inner(),
        at.kind,
        &at.target_id,
        &at.path,
        Some(&user.0.id),
    );
    let item = conditions::guarded(
        pool,
        config,
        at.kind,
        &at.target_id,
        &at.path,
        &cond.0,
        trash,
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
#[allow(clippy::too_many_arguments)]
pub async fn rename(
    pool: &State<DbPool>,
    config: &State<AppConfig>,
    unlock_state: &State<UnlockState>,
    user: SetupComplete,
    cond: WriteConditions,
    id: &str,
    body: Json<MoveRequest>,
) -> Result<Json<RenameResponse>, AppError> {
    let at = locate(pool, unlock_state, &user.0.id, id, SpaceNeed::Write).await?;
    if at.is_root() {
        return Err(AppError::Validation(
            "The root folder can't be renamed.".into(),
        ));
    }

    let name = match body.name.as_deref() {
        Some(n) => valid_name(n)?,
        None => at.name().to_string(),
    };
    let new_path = match body.parent_id.as_deref() {
        Some(pid) => {
            let parent =
                locate_folder(pool, unlock_state, &user.0.id, pid, SpaceNeed::Write).await?;
            if !parent.same_target(&at) {
                return Err(AppError::Validation(
                    "Moving between a library and a space, or between spaces, isn't supported."
                        .into(),
                ));
            }
            parent.child_path(&name)
        }
        None => {
            let parent = entry_ids::parent_of(&at.path);
            if parent.is_empty() {
                name
            } else {
                format!("{parent}/{name}")
            }
        }
    };

    let rename = ops::rename(pool, config, at.kind, &at.target_id, &at.path, &new_path);
    let result = conditions::guarded(
        pool,
        config,
        at.kind,
        &at.target_id,
        &at.path,
        &cond.0,
        rename,
    )
    .await?;
    let etag = fingerprints::current(pool, config, at.kind, &at.target_id, &result.new_path)
        .await
        .ok()
        .flatten()
        .map(|(_, etag)| etag);
    Ok(Json(RenameResponse {
        old_path: result.old_path,
        new_path: result.new_path,
        id: Some(id.to_string()),
        etag,
        message: "Entry renamed successfully.".into(),
    }))
}

pub fn routes() -> Vec<Route> {
    routes![
        info,
        list,
        download,
        delete,
        rename,
        write::create_folder,
        write::upload,
        write::replace_content,
    ]
}
