//! ID-based writes: create a folder, upload a new file into a folder, and
//! replace a file's content. Uploads go through the same quota check and
//! replaced-file handling as the path-based upload routes.

use rocket::data::{Data, ToByteUnit};
use rocket::serde::json::Json;
use rocket::State;
use serde::Deserialize;

use super::access::{locate, locate_folder, valid_name, Located};
use super::ops;
use crate::config::AppConfig;
use crate::db::DbPool;
use crate::errors::AppError;
use crate::guards::conditions_guard::WriteConditions;
use crate::guards::space_guard::SpaceNeed;
use crate::guards::SetupComplete;
use crate::routes::library::{InfoResponse, UploadResponse};
use crate::services::conditions::Precondition;
use crate::services::fs_service;
use crate::services::unlock_state::UnlockState;
use crate::services::{entry_ids, fingerprints, quota_service, replaced_files};
use crate::utils::format_bytes;

#[derive(Deserialize)]
pub struct CreateFolderRequest {
    pub name: String,
}

/// POST /api/v1/files/<id>/folders
///
/// Create a folder called `name` inside folder `<id>`. Unlike the path-based
/// `mkdir`, an existing entry of that name is a `conflict`.
#[post("/api/v1/files/<id>/folders", format = "json", data = "<body>")]
pub async fn create_folder(
    pool: &State<DbPool>,
    config: &State<AppConfig>,
    unlock_state: &State<UnlockState>,
    user: SetupComplete,
    id: &str,
    body: Json<CreateFolderRequest>,
) -> Result<Json<InfoResponse>, AppError> {
    let parent = locate_folder(pool, unlock_state, &user.0.id, id, SpaceNeed::Write).await?;
    let path = parent.child_path(&valid_name(&body.name)?);
    if fs_service::entry_exists(config, parent.kind, &parent.target_id, &path).await? {
        return Err(AppError::Conflict(
            "An entry with this name already exists.".into(),
        ));
    }
    ops::mkdir(config, parent.kind, &parent.target_id, &path).await?;
    fingerprints::changed(pool, parent.kind, &parent.target_id, &path, true).await;

    let mut entry = ops::info(
        config,
        unlock_state,
        parent.kind,
        &parent.target_id,
        &path,
        false,
    )
    .await?;
    fingerprints::describe(
        pool,
        config,
        parent.kind,
        &parent.target_id,
        std::slice::from_mut(&mut entry),
    )
    .await?;
    Ok(Json(InfoResponse { entry }))
}

/// POST /api/v1/files/<id>/upload?name=<name>&verify=<bool>
///
/// Upload the raw body as `name` inside folder `<id>`. A file of that name
/// is replaced (and kept in the trash), as with the path-based upload.
#[post("/api/v1/files/<id>/upload?<name>&<verify>", data = "<data>")]
#[allow(clippy::too_many_arguments)]
pub async fn upload(
    pool: &State<DbPool>,
    config: &State<AppConfig>,
    unlock_state: &State<UnlockState>,
    user: SetupComplete,
    cond: WriteConditions,
    id: &str,
    name: String,
    verify: Option<bool>,
    data: Data<'_>,
) -> Result<Json<UploadResponse>, AppError> {
    let parent = locate_folder(pool, unlock_state, &user.0.id, id, SpaceNeed::Write).await?;
    let path = parent.child_path(&valid_name(&name)?);
    let bytes = read_body(pool, config, data).await?;
    write_file(
        pool,
        config,
        unlock_state,
        &user.0.id,
        &parent,
        &path,
        bytes,
        verify.unwrap_or(false),
        &cond.0,
    )
    .await
    .map(Json)
}

/// PUT /api/v1/files/<id>/content?verify=<bool>
///
/// Replace the content of file `<id>` with the raw body. The ID stays the
/// same; the old content is kept in the trash.
#[put("/api/v1/files/<id>/content?<verify>", data = "<data>")]
#[allow(clippy::too_many_arguments)]
pub async fn replace_content(
    pool: &State<DbPool>,
    config: &State<AppConfig>,
    unlock_state: &State<UnlockState>,
    user: SetupComplete,
    cond: WriteConditions,
    id: &str,
    verify: Option<bool>,
    data: Data<'_>,
) -> Result<Json<UploadResponse>, AppError> {
    let at = locate(pool, unlock_state, &user.0.id, id, SpaceNeed::Write).await?;
    if at.is_dir {
        return Err(AppError::BadRequest("Not a file.".into()));
    }
    let bytes = read_body(pool, config, data).await?;
    let path = at.path.clone();
    write_file(
        pool,
        config,
        unlock_state,
        &user.0.id,
        &at,
        &path,
        bytes,
        verify.unwrap_or(false),
        &cond.0,
    )
    .await
    .map(Json)
}

/// The request body, up to the direct upload limit.
async fn read_body(pool: &DbPool, config: &AppConfig, data: Data<'_>) -> Result<Vec<u8>, AppError> {
    let config = crate::services::settings::effective(pool, config).await?;
    let allowed = config.direct_upload_limit().bytes();
    let stream = data
        .open(allowed)
        .into_bytes()
        .await
        .map_err(|e| AppError::Internal(format!("Failed to read upload data: {e}")))?;
    if !stream.is_complete() {
        return Err(AppError::Validation(format!(
            "Upload exceeds the maximum allowed size of {}.",
            format_bytes(allowed.into())
        )));
    }
    Ok(stream.into_inner())
}

/// Write `bytes` to `path` in the library or space of `at`.
#[allow(clippy::too_many_arguments)]
async fn write_file(
    pool: &DbPool,
    config: &AppConfig,
    unlock: &UnlockState,
    user_id: &str,
    at: &Located,
    path: &str,
    bytes: Vec<u8>,
    verify: bool,
    cond: &Precondition,
) -> Result<UploadResponse, AppError> {
    quota_service::ensure_room(
        pool,
        config,
        at.kind,
        &at.target_id,
        quota_service::estimated_disk_size(bytes.len() as u64, config.chunk_size_bytes),
        Some(path),
        None,
    )
    .await?;
    let (kind, target_id) = (at.kind, at.target_id.as_str());
    let result = replaced_files::replacing_if(
        pool,
        config,
        kind,
        target_id,
        path,
        Some(user_id),
        cond,
        move |to: String| async move {
            ops::upload(config, unlock, kind, target_id, &to, bytes, verify).await
        },
    )
    .await?;
    let (id, parent_id) =
        entry_ids::after_write(pool, at.kind, &at.target_id, &result.path, false).await;
    Ok(UploadResponse {
        path: result.path,
        size: result.size,
        disk_size: result.disk_size,
        checksum_sha256: result.checksum_sha256,
        mime_type: result.mime_type,
        id,
        parent_id,
        etag: result.etag,
        message: "File uploaded successfully.".into(),
    })
}
