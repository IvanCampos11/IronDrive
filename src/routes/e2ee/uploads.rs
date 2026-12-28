//! E2EE uploads (e2ee.md §7.1, §5.5).
//!
//! - `POST   /api/v1/e2ee/uploads`                         start: entry, version, ciphertext size
//! - `GET    /api/v1/e2ee/uploads/<id>`                    what the server has (for resuming)
//! - `PUT    /api/v1/e2ee/uploads/<id>/chunks/<index>`     one transport chunk, raw bytes
//! - `POST   /api/v1/e2ee/uploads/<id>/commit`             `Content-Digest`, `If-Match`
//! - `DELETE /api/v1/e2ee/uploads/<id>`                    cancel

use rocket::data::{Data, ToByteUnit};
use rocket::request::{FromRequest, Outcome, Request};
use rocket::serde::json::Json;
use rocket::{Route, State};
use serde::Serialize;

use crate::config::AppConfig;
use crate::db::DbPool;
use crate::errors::AppError;
use crate::guards::auth_guard::CurrentDevice;
use crate::guards::conditions_guard::WriteConditions;
use crate::guards::setup_guard::SetupComplete;
use crate::services::blobs::Blobs;
use crate::services::e2ee::commit::{self, CommitContext, CommitRequest, Committed};
use crate::services::e2ee::library;
use crate::services::e2ee::tree::Container;
use crate::services::e2ee::uploads::{self, ChunkOut, StartRequest, UploadOut};
use crate::services::e2ee::E2eeOn;

/// The raw `Content-Digest` header.
pub struct ContentDigest(pub Option<String>);

#[rocket::async_trait]
impl<'r> FromRequest<'r> for ContentDigest {
    type Error = std::convert::Infallible;

    async fn from_request(request: &'r Request<'_>) -> Outcome<Self, Self::Error> {
        Outcome::Success(ContentDigest(
            request
                .headers()
                .get_one("Content-Digest")
                .map(str::to_string),
        ))
    }
}

#[post("/api/v1/e2ee/uploads", format = "json", data = "<body>")]
pub async fn start(
    _on: E2eeOn,
    pool: &State<DbPool>,
    config: &State<AppConfig>,
    user: SetupComplete,
    body: Json<StartRequest>,
) -> Result<Json<UploadOut>, AppError> {
    let lib = library::require(pool.inner(), &user.0.id).await?;
    if body.container_id != lib.id {
        return Err(AppError::NotFound);
    }
    let c = Container::library(&lib);
    Ok(Json(
        uploads::start(pool.inner(), config.inner(), &user.0.id, &c, &body).await?,
    ))
}

#[get("/api/v1/e2ee/uploads/<id>")]
pub async fn status(
    _on: E2eeOn,
    pool: &State<DbPool>,
    user: SetupComplete,
    id: &str,
) -> Result<Json<UploadOut>, AppError> {
    let row = uploads::find(pool.inner(), id)
        .await?
        .filter(|r| r.user_id == user.0.id)
        .ok_or(AppError::NotFound)?;
    Ok(Json(uploads::out(pool.inner(), &row).await?))
}

#[put("/api/v1/e2ee/uploads/<id>/chunks/<index>", data = "<data>")]
pub async fn chunk(
    _on: E2eeOn,
    pool: &State<DbPool>,
    config: &State<AppConfig>,
    user: SetupComplete,
    id: &str,
    index: i64,
    data: Data<'_>,
) -> Result<Json<ChunkOut>, AppError> {
    let limit = config.chunk_size_bytes.saturating_add(1);
    let read = data
        .open(limit.bytes())
        .into_bytes()
        .await
        .map_err(|e| AppError::Internal(format!("Failed to read chunk data: {e}")))?;
    if !read.is_complete() {
        return Err(AppError::PayloadTooLarge(format!(
            "A chunk can't be larger than {} bytes.",
            config.chunk_size_bytes
        )));
    }
    Ok(Json(
        uploads::receive_chunk(
            pool.inner(),
            config.inner(),
            &user.0.id,
            id,
            index,
            &read.into_inner(),
        )
        .await?,
    ))
}

#[post("/api/v1/e2ee/uploads/<id>/commit", format = "json", data = "<body>")]
#[allow(clippy::too_many_arguments)]
pub async fn commit_upload(
    _on: E2eeOn,
    pool: &State<DbPool>,
    config: &State<AppConfig>,
    blobs: Blobs,
    user: SetupComplete,
    device: CurrentDevice,
    conditions: WriteConditions,
    digest: ContentDigest,
    id: &str,
    body: Json<CommitRequest>,
) -> Result<Json<Committed>, AppError> {
    let ctx = CommitContext {
        user_id: &user.0.id,
        device_id: device.0.as_deref(),
        digest: commit::parse_digest(digest.0.as_deref())?,
        precondition: &conditions.0,
    };
    Ok(Json(
        commit::commit(pool.inner(), config.inner(), blobs.store(), &ctx, id, &body).await?,
    ))
}

#[derive(Serialize)]
pub struct Cancelled {
    pub upload_id: String,
    pub message: &'static str,
}

#[delete("/api/v1/e2ee/uploads/<id>")]
pub async fn cancel(
    _on: E2eeOn,
    pool: &State<DbPool>,
    config: &State<AppConfig>,
    user: SetupComplete,
    id: &str,
) -> Result<Json<Cancelled>, AppError> {
    uploads::cancel(pool.inner(), config.inner(), &user.0.id, id).await?;
    Ok(Json(Cancelled {
        upload_id: id.to_string(),
        message: "Upload cancelled.",
    }))
}

pub fn routes() -> Vec<Route> {
    routes![start, status, chunk, commit_upload, cancel]
}
