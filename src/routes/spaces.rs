//! API routes for spaces, access control, and space file operations.

use rocket::data::{Data, ToByteUnit};
use rocket::serde::json::Json;
use rocket::Route;
use rocket::State;
use serde::{Deserialize, Serialize};

use crate::config::AppConfig;
use crate::db::DbPool;
use crate::errors::AppError;
use crate::guards::conditions_guard::WriteConditions;
use crate::guards::setup_guard::SetupComplete;
use crate::guards::space_guard::{SpaceAdmin, SpaceReader, SpaceWriter};
use crate::routes::download::{stream_file, RangeHeader, StreamedDownload};
use crate::routes::library::{
    CancelChunkUploadResponse, ChunkUploadResponse, CompleteChunkUploadRequest, FileChunkDownload,
    InitChunkDownloadResponse, InitChunkUploadRequest, InitChunkUploadResponse,
};
use crate::services::crypto_service::MasterKey;
use crate::services::entry_ids;
use crate::services::fingerprints;
use crate::services::fs_service::{self, FsEntry, TargetKind};
use crate::services::replaced_files;
use crate::services::space_service;
use crate::services::unlock_state::UnlockState;
use crate::services::{chunk_service, conditions, key_service, quota_service, trash_service};
use crate::utils::format_bytes;

// Request and response DTOs.

#[derive(Deserialize)]
pub struct CreateSpaceRequest {
    pub name: String,
    /// `"user"` (default) or `"group"`.
    #[serde(default = "default_owner_type")]
    pub owner_type: String,
    /// Required when `owner_type` is `"group"` — the group ID.
    pub group_id: Option<String>,
    /// Set to make the space password-protected: every member must enter it.
    /// Omit for standard protection, which follows your account's tier.
    #[serde(default)]
    pub password: Option<String>,
}

fn default_owner_type() -> String {
    "user".into()
}

#[derive(Deserialize)]
pub struct UpdateSpaceRequest {
    pub name: String,
}

#[derive(Serialize)]
pub struct SpaceResponse {
    pub id: String,
    pub name: String,
    pub owner_type: String,
    pub owner_id: String,
    pub encryption_mode: String,
    pub created_at: String,
    pub grantee_count: i64,
    pub user_permission: String,
}

#[derive(Serialize)]
pub struct SpaceListResponse {
    pub spaces: Vec<SpaceResponse>,
}

#[derive(Serialize)]
pub struct MessageResponse {
    pub message: String,
}

// --- Access DTOs ---

#[derive(Deserialize)]
pub struct GrantUserAccessRequest {
    pub username: String,
    pub permission: String,
}

#[derive(Deserialize)]
pub struct GrantGroupAccessRequest {
    pub group_id: String,
    pub permission: String,
}

#[derive(Deserialize)]
pub struct UpdateAccessRequest {
    pub permission: String,
}

#[derive(Serialize)]
pub struct AccessResponse {
    pub space_id: String,
    pub grantee_type: String,
    pub grantee_id: String,
    pub permission: String,
    pub granted_at: String,
}

#[derive(Serialize)]
pub struct AccessDetailResponse {
    pub space_id: String,
    pub grantee_type: String,
    pub grantee_id: String,
    pub permission: String,
    pub granted_at: String,
    pub grantee_name: String,
}

#[derive(Serialize)]
pub struct AccessListResponse {
    pub access: Vec<AccessDetailResponse>,
}

// --- Filesystem DTOs ---

#[derive(Deserialize)]
pub struct MkdirRequest {
    pub path: String,
}

#[derive(Serialize)]
pub struct MkdirResponse {
    pub path: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub id: Option<String>,
    pub message: String,
}

#[derive(Deserialize)]
pub struct RenameRequest {
    pub old_path: String,
    pub new_path: String,
}

#[derive(Serialize)]
pub struct RenameResponse {
    pub old_path: String,
    pub new_path: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub id: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub etag: Option<String>,
    pub message: String,
}

#[derive(Serialize)]
pub struct DeleteResponse {
    pub message: String,
    /// Set when the entry went to the trash; pass it to the trash restore
    /// endpoint to undo. Absent for `permanent=true` deletes.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub trash_id: Option<String>,
}

#[derive(Serialize)]
pub struct ListResponse {
    pub path: String,
    pub entries: Vec<FsEntry>,
}

#[derive(Serialize)]
pub struct UploadResponse {
    pub path: String,
    pub size: u64,
    pub disk_size: u64,
    pub checksum_sha256: String,
    pub mime_type: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub id: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub parent_id: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub etag: Option<String>,
    pub message: String,
}

#[derive(Serialize)]
pub struct InfoResponse {
    #[serde(flatten)]
    pub entry: FsEntry,
}

#[derive(Serialize)]
pub struct UsageResponse {
    pub disk_bytes: u64,
    pub file_count: u64,
    pub dir_count: u64,
}

// Helpers.

fn space_response(s: &crate::models::space::SpaceWithMeta) -> SpaceResponse {
    SpaceResponse {
        id: s.space.id.clone(),
        name: s.space.name.clone(),
        owner_type: s.space.owner_type.clone(),
        owner_id: s.space.owner_id.clone(),
        encryption_mode: s.space.encryption_mode.clone(),
        created_at: s.space.created_at.clone(),
        grantee_count: s.grantee_count,
        user_permission: s.user_permission.clone(),
    }
}

// CRUD routes.

/// POST /api/v1/spaces — Create a new space.
#[post("/api/v1/spaces", format = "json", data = "<body>")]
pub async fn create_space(
    pool: &State<DbPool>,
    config: &State<AppConfig>,
    master_key: &State<MasterKey>,
    unlock_state: &State<UnlockState>,
    user: SetupComplete,
    body: Json<CreateSpaceRequest>,
) -> Result<Json<SpaceResponse>, AppError> {
    let (owner_type, owner_id) = match body.owner_type.as_str() {
        "group" => {
            let group_id = body.group_id.as_deref().ok_or_else(|| {
                AppError::Validation("group_id is required when owner_type is 'group'.".into())
            })?;
            ("group", group_id)
        }
        "user" | "" => ("user", user.0.id.as_str()),
        other => {
            return Err(AppError::Validation(format!(
                "Invalid owner_type '{other}'. Must be 'user' or 'group'."
            )));
        }
    };
    let result = space_service::create_space_with(
        pool.inner(),
        config.inner(),
        master_key.inner(),
        unlock_state.inner(),
        owner_type,
        owner_id,
        &user.0.id,
        &body.name,
        body.password.as_deref().filter(|p| !p.is_empty()),
    )
    .await?;

    Ok(Json(space_response(&result)))
}

/// GET /api/v1/spaces — List all spaces the user can access.
#[get("/api/v1/spaces")]
pub async fn list_spaces(
    pool: &State<DbPool>,
    user: SetupComplete,
) -> Result<Json<SpaceListResponse>, AppError> {
    let spaces = space_service::list_user_spaces(pool.inner(), &user.0.id).await?;

    let spaces = spaces.iter().map(space_response).collect();

    Ok(Json(SpaceListResponse { spaces }))
}

/// GET /api/v1/spaces/<_id> — Get a single space.
#[get("/api/v1/spaces/<_id>")]
pub async fn get_space(_id: &str, reader: SpaceReader) -> Result<Json<SpaceResponse>, AppError> {
    Ok(Json(space_response(&reader.space)))
}

/// PUT /api/v1/spaces/<_id> — Update space name.
#[put("/api/v1/spaces/<_id>", format = "json", data = "<body>")]
pub async fn update_space(
    pool: &State<DbPool>,
    _id: &str,
    admin: SpaceAdmin,
    body: Json<UpdateSpaceRequest>,
) -> Result<Json<SpaceResponse>, AppError> {
    space_service::update_space(
        pool.inner(),
        &admin.user.id,
        &admin.space.space.id,
        &body.name,
    )
    .await?;

    // Re-fetch with meta for the response.
    let refreshed =
        space_service::get_space(pool.inner(), &admin.user.id, &admin.space.space.id).await?;

    Ok(Json(space_response(&refreshed)))
}

/// DELETE /api/v1/spaces/<_id> — Move a space to the trash.
#[delete("/api/v1/spaces/<_id>")]
pub async fn delete_space(
    pool: &State<DbPool>,
    unlock_state: &State<UnlockState>,
    _id: &str,
    admin: SpaceAdmin,
) -> Result<Json<MessageResponse>, AppError> {
    space_service::delete_space(
        pool.inner(),
        unlock_state.inner(),
        &admin.user.id,
        &admin.space.space.id,
    )
    .await?;

    Ok(Json(MessageResponse {
        message: "Space moved to the trash.".into(),
    }))
}

// Access management routes.

/// GET /api/v1/spaces/<_id>/access — List all access entries.
#[get("/api/v1/spaces/<_id>/access")]
pub async fn list_access(
    pool: &State<DbPool>,
    _id: &str,
    reader: SpaceReader,
) -> Result<Json<AccessListResponse>, AppError> {
    let entries =
        space_service::list_access(pool.inner(), &reader.user.id, &reader.space.space.id).await?;

    let access = entries
        .into_iter()
        .map(|a| AccessDetailResponse {
            space_id: a.space_id,
            grantee_type: a.grantee_type,
            grantee_id: a.grantee_id,
            permission: a.permission,
            granted_at: a.granted_at,
            grantee_name: a.grantee_name,
        })
        .collect();

    Ok(Json(AccessListResponse { access }))
}

/// POST /api/v1/spaces/<_id>/access/user — Grant user access.
#[post("/api/v1/spaces/<_id>/access/user", format = "json", data = "<body>")]
pub async fn grant_user_access(
    pool: &State<DbPool>,
    unlock_state: &State<UnlockState>,
    _id: &str,
    admin: SpaceAdmin,
    body: Json<GrantUserAccessRequest>,
) -> Result<Json<AccessResponse>, AppError> {
    let access = space_service::grant_user_access(
        pool.inner(),
        &admin.user.id,
        &admin.space.space.id,
        &body.username,
        &body.permission,
    )
    .await?;
    key_service::resync_space(pool.inner(), unlock_state.inner(), &admin.space.space.id).await;

    Ok(Json(AccessResponse {
        space_id: access.space_id,
        grantee_type: access.grantee_type,
        grantee_id: access.grantee_id,
        permission: access.permission,
        granted_at: access.granted_at,
    }))
}

/// POST /api/v1/spaces/<_id>/access/group — Grant group access.
#[post("/api/v1/spaces/<_id>/access/group", format = "json", data = "<body>")]
pub async fn grant_group_access(
    pool: &State<DbPool>,
    unlock_state: &State<UnlockState>,
    _id: &str,
    admin: SpaceAdmin,
    body: Json<GrantGroupAccessRequest>,
) -> Result<Json<AccessResponse>, AppError> {
    let access = space_service::grant_group_access(
        pool.inner(),
        &admin.user.id,
        &admin.space.space.id,
        &body.group_id,
        &body.permission,
    )
    .await?;
    key_service::resync_space(pool.inner(), unlock_state.inner(), &admin.space.space.id).await;

    Ok(Json(AccessResponse {
        space_id: access.space_id,
        grantee_type: access.grantee_type,
        grantee_id: access.grantee_id,
        permission: access.permission,
        granted_at: access.granted_at,
    }))
}

/// PUT /api/v1/spaces/<_id>/access/<grantee_type>/<grantee_id> — Update permission.
#[put(
    "/api/v1/spaces/<_id>/access/<grantee_type>/<grantee_id>",
    format = "json",
    data = "<body>"
)]
pub async fn update_access(
    pool: &State<DbPool>,
    _id: &str,
    grantee_type: &str,
    grantee_id: &str,
    admin: SpaceAdmin,
    body: Json<UpdateAccessRequest>,
) -> Result<Json<AccessResponse>, AppError> {
    let access = space_service::update_access_permission(
        pool.inner(),
        &admin.user.id,
        &admin.space.space.id,
        grantee_type,
        grantee_id,
        &body.permission,
    )
    .await?;

    Ok(Json(AccessResponse {
        space_id: access.space_id,
        grantee_type: access.grantee_type,
        grantee_id: access.grantee_id,
        permission: access.permission,
        granted_at: access.granted_at,
    }))
}

/// DELETE /api/v1/spaces/<_id>/access/<grantee_type>/<grantee_id> — Revoke access.
#[delete("/api/v1/spaces/<_id>/access/<grantee_type>/<grantee_id>")]
pub async fn revoke_access(
    pool: &State<DbPool>,
    unlock_state: &State<UnlockState>,
    _id: &str,
    grantee_type: &str,
    grantee_id: &str,
    admin: SpaceAdmin,
) -> Result<Json<MessageResponse>, AppError> {
    space_service::revoke_access(
        pool.inner(),
        &admin.user.id,
        &admin.space.space.id,
        grantee_type,
        grantee_id,
    )
    .await?;
    key_service::resync_space(pool.inner(), unlock_state.inner(), &admin.space.space.id).await;

    Ok(Json(MessageResponse {
        message: "Access revoked successfully.".into(),
    }))
}

// Filesystem routes.

/// GET /api/v1/spaces/<_id>/files/list?path=<path>&integrity=<bool>
#[get("/api/v1/spaces/<_id>/files/list?<path>&<integrity>")]
pub async fn list_files(
    pool: &State<DbPool>,
    config: &State<AppConfig>,
    unlock_state: &State<UnlockState>,
    _id: &str,
    reader: SpaceReader,
    path: Option<String>,
    integrity: Option<bool>,
) -> Result<Json<ListResponse>, AppError> {
    let user_path = path.as_deref().unwrap_or("");
    let check_integrity = integrity.unwrap_or(false);

    let mut entries = fs_service::list_space_directory(
        config.inner(),
        unlock_state.inner(),
        &reader.space.space.id,
        user_path,
        check_integrity,
    )
    .await?;
    fingerprints::describe(
        pool.inner(),
        config.inner(),
        TargetKind::Space,
        &reader.space.space.id,
        &mut entries,
    )
    .await?;

    Ok(Json(ListResponse {
        path: user_path.to_string(),
        entries,
    }))
}

/// POST /api/v1/spaces/<_id>/files/mkdir
#[post("/api/v1/spaces/<_id>/files/mkdir", format = "json", data = "<body>")]
pub async fn mkdir(
    pool: &State<DbPool>,
    config: &State<AppConfig>,
    _id: &str,
    writer: SpaceWriter,
    body: Json<MkdirRequest>,
) -> Result<Json<MkdirResponse>, AppError> {
    let space_id = &writer.space.space.id;
    let path = fs_service::create_space_directory(config.inner(), space_id, &body.path).await?;
    fingerprints::changed(pool.inner(), TargetKind::Space, space_id, &path, true).await;
    let (id, _) =
        entry_ids::after_write(pool.inner(), TargetKind::Space, space_id, &path, true).await;

    Ok(Json(MkdirResponse {
        path,
        id,
        message: "Directory created successfully.".into(),
    }))
}

/// POST /api/v1/spaces/<_id>/files/upload?path=<path>&verify=<bool>
#[post("/api/v1/spaces/<_id>/files/upload?<path>&<verify>", data = "<data>")]
#[allow(clippy::too_many_arguments)]
pub async fn upload(
    pool: &State<DbPool>,
    config: &State<AppConfig>,
    unlock_state: &State<UnlockState>,
    _id: &str,
    writer: SpaceWriter,
    cond: WriteConditions,
    path: String,
    verify: Option<bool>,
    data: Data<'_>,
) -> Result<Json<UploadResponse>, AppError> {
    let write_verify = verify.unwrap_or(false);

    let config = &crate::services::settings::effective(pool.inner(), config.inner()).await?;
    let allowed_bytes = config.direct_upload_limit().bytes();
    let stream = data
        .open(allowed_bytes)
        .into_bytes()
        .await
        .map_err(|e| AppError::Internal(format!("Failed to read upload data: {e}")))?;

    if !stream.is_complete() {
        return Err(AppError::Validation(format!(
            "Upload exceeds the maximum allowed size of {}.",
            format_bytes(allowed_bytes.into())
        )));
    }

    let bytes = stream.into_inner();
    let space_id = &writer.space.space.id;

    quota_service::ensure_room(
        pool.inner(),
        config.inner(),
        TargetKind::Space,
        space_id,
        quota_service::estimated_disk_size(bytes.len() as u64, config.chunk_size_bytes),
        Some(&path),
        None,
    )
    .await?;

    let space_id = space_id.as_str();
    let result = replaced_files::replacing_if(
        pool.inner(),
        config.inner(),
        TargetKind::Space,
        space_id,
        &path,
        Some(&writer.user.id),
        &cond.0,
        move |to: String| async move {
            fs_service::upload_space_file_owned(
                config.inner(),
                unlock_state.inner(),
                space_id,
                &to,
                bytes,
                write_verify,
            )
            .await
        },
    )
    .await?;
    let (id, parent_id) = entry_ids::after_write(
        pool.inner(),
        TargetKind::Space,
        space_id,
        &result.path,
        false,
    )
    .await;

    Ok(Json(UploadResponse {
        path: result.path,
        size: result.size,
        disk_size: result.disk_size,
        checksum_sha256: result.checksum_sha256,
        mime_type: result.mime_type,
        id,
        parent_id,
        etag: result.etag,
        message: "File uploaded successfully.".into(),
    }))
}

/// GET /api/v1/spaces/<_id>/files/download?path=<path>
///
/// Streams the decrypted file. Supports `Range` requests.
#[get("/api/v1/spaces/<_id>/files/download?<path>")]
pub async fn download(
    pool: &State<DbPool>,
    config: &State<AppConfig>,
    unlock_state: &State<UnlockState>,
    _id: &str,
    reader: SpaceReader,
    range: RangeHeader,
    path: String,
) -> Result<StreamedDownload, AppError> {
    stream_file(
        pool.inner(),
        config.inner(),
        unlock_state.inner(),
        TargetKind::Space,
        &reader.space.space.id,
        &path,
        &range,
    )
    .await
}

/// DELETE /api/v1/spaces/<_id>/files/delete?path=<path>
#[delete("/api/v1/spaces/<_id>/files/delete?<path>&<permanent>")]
#[allow(clippy::too_many_arguments)]
pub async fn delete_file(
    pool: &State<DbPool>,
    config: &State<AppConfig>,
    _id: &str,
    writer: SpaceWriter,
    cond: WriteConditions,
    path: String,
    permanent: Option<bool>,
) -> Result<Json<DeleteResponse>, AppError> {
    let space_id = &writer.space.space.id;
    let (pool, config) = (pool.inner(), config.inner());
    let kind = TargetKind::Space;
    if permanent.unwrap_or(false) {
        // Skipping the trash removes data for everyone: space admins only.
        if writer.space.user_permission != "admin" {
            return Err(AppError::Forbidden);
        }
        conditions::guarded(pool, config, kind, space_id, &path, &cond.0, async {
            fs_service::delete_space_entry(pool, config, space_id, &path).await
        })
        .await?;
        return Ok(Json(DeleteResponse {
            message: "Entry deleted permanently.".into(),
            trash_id: None,
        }));
    }

    let item = conditions::guarded(pool, config, kind, space_id, &path, &cond.0, async {
        trash_service::move_to_trash(pool, config, kind, space_id, &path, Some(&writer.user.id))
            .await
    })
    .await?;
    Ok(Json(DeleteResponse {
        message: "Moved to trash.".into(),
        trash_id: Some(item.id),
    }))
}

/// POST /api/v1/spaces/<_id>/files/rename
#[post("/api/v1/spaces/<_id>/files/rename", format = "json", data = "<body>")]
pub async fn rename_file(
    pool: &State<DbPool>,
    config: &State<AppConfig>,
    _id: &str,
    writer: SpaceWriter,
    cond: WriteConditions,
    body: Json<RenameRequest>,
) -> Result<Json<RenameResponse>, AppError> {
    let space_id = &writer.space.space.id;
    let (pool, config) = (pool.inner(), config.inner());
    let kind = TargetKind::Space;
    let result = conditions::guarded(
        pool,
        config,
        kind,
        space_id,
        &body.old_path,
        &cond.0,
        fs_service::rename_space_entry(pool, config, space_id, &body.old_path, &body.new_path),
    )
    .await?;
    let id = entry_ids::recorded(pool, kind, space_id, &result.new_path).await;
    let etag = fingerprints::current(pool, config, kind, space_id, &result.new_path)
        .await
        .ok()
        .flatten()
        .map(|(_, etag)| etag);

    Ok(Json(RenameResponse {
        old_path: result.old_path,
        new_path: result.new_path,
        id,
        etag,
        message: "Entry renamed successfully.".into(),
    }))
}

/// GET /api/v1/spaces/<_id>/files/info?path=<path>&integrity=<bool>
#[get("/api/v1/spaces/<_id>/files/info?<path>&<integrity>")]
pub async fn file_info(
    pool: &State<DbPool>,
    config: &State<AppConfig>,
    unlock_state: &State<UnlockState>,
    _id: &str,
    reader: SpaceReader,
    path: Option<String>,
    integrity: Option<bool>,
) -> Result<Json<InfoResponse>, AppError> {
    let user_path = path.as_deref().unwrap_or("");
    let check_integrity = integrity.unwrap_or(false);

    let mut entry = fs_service::get_space_entry_info(
        config.inner(),
        unlock_state.inner(),
        &reader.space.space.id,
        user_path,
        check_integrity,
    )
    .await?;
    fingerprints::describe(
        pool.inner(),
        config.inner(),
        TargetKind::Space,
        &reader.space.space.id,
        std::slice::from_mut(&mut entry),
    )
    .await?;

    Ok(Json(InfoResponse { entry }))
}

/// GET /api/v1/spaces/<_id>/files/usage?path=<path>
#[get("/api/v1/spaces/<_id>/files/usage?<path>")]
pub async fn file_usage(
    config: &State<AppConfig>,
    _id: &str,
    reader: SpaceReader,
    path: Option<String>,
) -> Result<Json<UsageResponse>, AppError> {
    let user_path = path.as_deref().unwrap_or("");

    let result =
        fs_service::calculate_space_usage(config.inner(), &reader.space.space.id, user_path)
            .await?;

    Ok(Json(UsageResponse {
        disk_bytes: result.disk_bytes,
        file_count: result.file_count,
        dir_count: result.dir_count,
    }))
}

// Route collection.

// ---------------------------------------------------------------------------
// Chunked transfers (mirror /api/v1/library/chunked/*)
// ---------------------------------------------------------------------------

/// POST /api/v1/spaces/<id>/files/chunked/init — start a chunked upload.
#[post(
    "/api/v1/spaces/<_id>/files/chunked/init",
    format = "json",
    data = "<body>"
)]
pub async fn chunked_init_upload(
    pool: &State<DbPool>,
    config: &State<AppConfig>,
    _id: &str,
    writer: SpaceWriter,
    body: Json<InitChunkUploadRequest>,
) -> Result<Json<InitChunkUploadResponse>, AppError> {
    let target_path = body
        .target_path(pool.inner(), TargetKind::Space, &writer.space.space.id)
        .await?;
    let result = chunk_service::init_upload(
        pool.inner(),
        config.inner(),
        chunk_service::InitUploadParams {
            user_id: writer.user.id.clone(),
            target_id: writer.space.space.id.clone(),
            target_type: "space".to_string(),
            target_path,
            total_chunks: body.total_chunks,
            total_bytes: body.total_bytes,
            checksum_sha256: body.checksum_sha256.clone(),
        },
    )
    .await?;

    Ok(Json(InitChunkUploadResponse {
        upload_id: result.upload_id,
        chunk_size_bytes: result.chunk_size_bytes,
        total_chunks: result.total_chunks,
        total_bytes: result.total_bytes,
        expires_at: result.expires_at,
        message: "Chunked upload initialized.".into(),
    }))
}

/// PUT /api/v1/spaces/<id>/files/chunked/upload/<upload_id>/<chunk_index>
#[put(
    "/api/v1/spaces/<_id>/files/chunked/upload/<upload_id>/<chunk_index>",
    data = "<data>"
)]
pub async fn chunked_receive_chunk(
    pool: &State<DbPool>,
    config: &State<AppConfig>,
    _id: &str,
    writer: SpaceWriter,
    upload_id: &str,
    chunk_index: u32,
    data: Data<'_>,
) -> Result<Json<ChunkUploadResponse>, AppError> {
    let stream = data
        .open((config.chunk_size_bytes + 1).bytes())
        .into_bytes()
        .await
        .map_err(|e| AppError::Internal(format!("Failed to read chunk data: {e}")))?;
    if !stream.is_complete() {
        return Err(AppError::Validation(format!(
            "Chunk exceeds the maximum chunk size of {} bytes.",
            config.chunk_size_bytes
        )));
    }

    let result = chunk_service::receive_chunk(
        pool.inner(),
        config.inner(),
        &writer.user.id,
        &writer.space.space.id,
        "space",
        upload_id,
        chunk_index,
        &stream.into_inner(),
    )
    .await?;

    Ok(Json(ChunkUploadResponse {
        upload_id: result.upload_id,
        chunk_index: result.chunk_index,
        received_chunks: result.received_chunks,
        total_chunks: result.total_chunks,
        message: "Chunk received.".into(),
    }))
}

/// POST /api/v1/spaces/<id>/files/chunked/complete
#[post(
    "/api/v1/spaces/<_id>/files/chunked/complete",
    format = "json",
    data = "<body>"
)]
pub async fn chunked_complete_upload(
    pool: &State<DbPool>,
    config: &State<AppConfig>,
    unlock_state: &State<UnlockState>,
    _id: &str,
    writer: SpaceWriter,
    cond: WriteConditions,
    body: Json<CompleteChunkUploadRequest>,
) -> Result<Json<UploadResponse>, AppError> {
    let result = chunk_service::complete_upload(
        pool.inner(),
        config.inner(),
        unlock_state.inner(),
        &writer.user.id,
        &writer.space.space.id,
        "space",
        &body.upload_id,
        body.verify.unwrap_or(false),
        &cond.0,
    )
    .await?;
    let (id, parent_id) = entry_ids::after_write(
        pool.inner(),
        TargetKind::Space,
        &writer.space.space.id,
        &result.path,
        false,
    )
    .await;

    Ok(Json(UploadResponse {
        path: result.path,
        size: result.size,
        disk_size: result.disk_size,
        checksum_sha256: result.checksum_sha256,
        mime_type: result.mime_type,
        id,
        parent_id,
        etag: result.etag,
        message: "Chunked upload completed successfully.".into(),
    }))
}

/// GET /api/v1/spaces/<_id>/files/chunked/progress?upload_id=<id>
///
/// Encryption progress of a chunked upload while its `complete` request runs:
/// `{"active": true, "done_bytes", "total_bytes", "elapsed_ms"}`, or
/// `{"active": false}` before it starts and after it finishes.
#[get("/api/v1/spaces/<_id>/files/chunked/progress?<upload_id>")]
pub async fn chunked_upload_progress(
    _id: &str,
    writer: SpaceWriter,
    upload_id: String,
) -> Json<serde_json::Value> {
    Json(crate::services::upload_progress::progress_json(
        &upload_id,
        &writer.user.id,
    ))
}

/// DELETE /api/v1/spaces/<id>/files/chunked/cancel?upload_id=<upload_id>
#[delete("/api/v1/spaces/<_id>/files/chunked/cancel?<upload_id>")]
pub async fn chunked_cancel_upload(
    pool: &State<DbPool>,
    config: &State<AppConfig>,
    _id: &str,
    writer: SpaceWriter,
    upload_id: String,
) -> Result<Json<CancelChunkUploadResponse>, AppError> {
    chunk_service::cancel_upload(
        pool.inner(),
        config.inner(),
        &writer.user.id,
        &writer.space.space.id,
        "space",
        &upload_id,
    )
    .await?;

    Ok(Json(CancelChunkUploadResponse {
        upload_id,
        message: "Chunked upload canceled and cleaned up.".into(),
    }))
}

/// GET /api/v1/spaces/<id>/files/chunked/download/init?path=<path>
#[get("/api/v1/spaces/<_id>/files/chunked/download/init?<path>")]
pub async fn chunked_init_download(
    config: &State<AppConfig>,
    unlock_state: &State<UnlockState>,
    _id: &str,
    reader: SpaceReader,
    path: String,
) -> Result<Json<InitChunkDownloadResponse>, AppError> {
    let result = chunk_service::init_download(
        config.inner(),
        unlock_state.inner(),
        &reader.user.id,
        &reader.space.space.id,
        TargetKind::Space,
        &path,
    )
    .await?;

    Ok(Json(InitChunkDownloadResponse {
        token: result.token,
        filename: result.filename,
        mime_type: result.mime_type,
        chunk_size_bytes: result.chunk_size_bytes,
        total_chunks: result.total_chunks,
        total_bytes: result.total_bytes,
        expires_at: result.expires_at,
    }))
}

/// GET /api/v1/spaces/<id>/files/chunked/download/chunk?token=<token>&index=<n>
#[get("/api/v1/spaces/<_id>/files/chunked/download/chunk?<token>&<index>")]
pub async fn chunked_download_chunk(
    config: &State<AppConfig>,
    unlock_state: &State<UnlockState>,
    _id: &str,
    reader: SpaceReader,
    token: String,
    index: u32,
) -> Result<FileChunkDownload, AppError> {
    let result = chunk_service::serve_chunk(
        config.inner(),
        unlock_state.inner(),
        &reader.user.id,
        TargetKind::Space,
        &reader.space.space.id,
        &token,
        index,
    )
    .await?;

    Ok(FileChunkDownload {
        data: result.data,
        checksum_sha256: result.checksum_sha256,
        chunk_index: result.chunk_index,
        total_chunks: result.total_chunks,
        total_bytes: result.total_bytes,
    })
}

pub fn routes() -> Vec<Route> {
    routes![
        // CRUD
        create_space,
        list_spaces,
        get_space,
        update_space,
        delete_space,
        // Access management
        list_access,
        grant_user_access,
        grant_group_access,
        update_access,
        revoke_access,
        // Filesystem
        list_files,
        mkdir,
        upload,
        download,
        delete_file,
        rename_file,
        file_info,
        file_usage,
        // Chunked transfers
        chunked_init_upload,
        chunked_receive_chunk,
        chunked_complete_upload,
        chunked_upload_progress,
        chunked_cancel_upload,
        chunked_init_download,
        chunked_download_chunk,
    ]
}
