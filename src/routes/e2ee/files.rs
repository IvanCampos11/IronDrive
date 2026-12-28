//! E2EE files: the library, entries, versions and the trash (e2ee.md §7,
//! §14, §17). ID routes only: the server has no names, so path routes can't
//! address any of this (`409 e2ee_space` from `/api/v1/files/<id>`).
//!
//! - `GET/POST /api/v1/e2ee/library`                 the caller's E2EE library
//! - `GET    /api/v1/e2ee/entries/<id>`              one entry
//! - `GET    /api/v1/e2ee/entries/<id>/children`     a folder's (or the root's) entries
//! - `POST   /api/v1/e2ee/entries/<id>/folders`      a new folder in it
//! - `PATCH  /api/v1/e2ee/entries/<id>`              rename or move (`If-Match`)
//! - `POST   /api/v1/e2ee/entries/<id>/keys`         new key versions on its path
//! - `DELETE /api/v1/e2ee/entries/<id>?<permanent>`  to the trash, or for good (`If-Match`)
//! - `POST   /api/v1/e2ee/entries/<id>/restore`      out of the trash
//! - `GET    /api/v1/e2ee/entries/<id>/versions`     history, conflicts included
//! - `POST   /api/v1/e2ee/entries/<id>/versions`     restore a version as current (`If-Match`)
//! - `POST   /api/v1/e2ee/entries/<id>/files`        "Keep both": a new file reusing a version
//! - `DELETE /api/v1/e2ee/versions/<id>`             set a version that isn't current aside
//! - `GET    /api/v1/e2ee/versions/<id>/blob`        the ciphertext, with `Range`
//! - `GET/DELETE /api/v1/e2ee/trash`                 list or empty the trash

use rocket::http::{ContentType, Header, Status};
use rocket::request::Request;
use rocket::response::{self, Responder, Response};
use rocket::serde::json::Json;
use rocket::{Route, State};
use serde::Serialize;

use crate::db::DbPool;
use crate::errors::AppError;
use crate::guards::auth_guard::CurrentDevice;
use crate::guards::conditions_guard::WriteConditions;
use crate::guards::setup_guard::SetupComplete;
use crate::routes::download::{parse_range, ByteRange, RangeHeader};
use crate::services::blobs::{Blobs, Reader};
use crate::services::e2ee::commit::CommitContext;
use crate::services::e2ee::entries::{self, FolderIn, KeysIn, MoveIn, RestoreIn};
use crate::services::e2ee::library::{self, CreateRequest, LibraryOut};
use crate::services::e2ee::tree::{self, Container};
use crate::services::e2ee::versions::{self, CopyFileIn, CopyIn, History};
use crate::services::e2ee::views::{self, EntryOut};
use crate::services::e2ee::{b64, keyring, parse_id, E2eeOn};

/// The caller's library as a container.
async fn container(pool: &DbPool, user_id: &str) -> Result<Container, AppError> {
    Ok(Container::library(&library::require(pool, user_id).await?))
}

/// An ID from the path, normalised (`404` if it isn't one).
fn id_of(text: &str) -> Result<String, AppError> {
    parse_id("id", text)
        .map(|id| id.to_hyphenated())
        .map_err(|_| AppError::NotFound)
}

#[get("/api/v1/e2ee/library")]
pub async fn get_library(
    _on: E2eeOn,
    pool: &State<DbPool>,
    user: SetupComplete,
) -> Result<Json<LibraryOut>, AppError> {
    let row = library::require(pool.inner(), &user.0.id).await?;
    Ok(Json(library::out(pool.inner(), &row).await?))
}

#[post("/api/v1/e2ee/library", format = "json", data = "<body>")]
pub async fn create_library(
    _on: E2eeOn,
    pool: &State<DbPool>,
    blobs: Blobs,
    user: SetupComplete,
    body: Json<CreateRequest>,
) -> Result<Json<LibraryOut>, AppError> {
    let out = library::create(pool.inner(), &user.0.id, &body).await?;
    keyring::refresh_quietly(pool.inner(), blobs.store(), &user.0.id).await;
    Ok(Json(out))
}

#[get("/api/v1/e2ee/entries/<id>")]
pub async fn get_entry(
    _on: E2eeOn,
    pool: &State<DbPool>,
    user: SetupComplete,
    id: &str,
) -> Result<Json<EntryOut>, AppError> {
    let c = container(pool.inner(), &user.0.id).await?;
    let mut conn = pool.acquire().await?;
    let row = tree::entry_in(&mut conn, &c, &id_of(id)?).await?;
    Ok(Json(views::entry_out(&mut conn, row).await?))
}

#[derive(Serialize)]
pub struct Children {
    pub id: String,
    pub etag: String,
    pub entries: Vec<EntryOut>,
}

#[get("/api/v1/e2ee/entries/<id>/children")]
pub async fn children(
    _on: E2eeOn,
    pool: &State<DbPool>,
    user: SetupComplete,
    id: &str,
) -> Result<Json<Children>, AppError> {
    let lib = library::require(pool.inner(), &user.0.id).await?;
    let c = Container::library(&lib);
    let id = id_of(id)?;
    let mut conn = pool.acquire().await?;
    let etag = if id == c.id {
        format!("r{}", lib.revision)
    } else {
        let e = tree::entry_in(&mut conn, &c, &id).await?;
        if !e.is_folder() {
            return Err(AppError::BadRequest("This is a file.".into()));
        }
        if e.deleted_at.is_some() {
            return Err(tree::in_trash());
        }
        e.etag()
    };
    let entries = views::children(&mut conn, &id).await?;
    Ok(Json(Children { id, etag, entries }))
}

#[post("/api/v1/e2ee/entries/<id>/folders", format = "json", data = "<body>")]
pub async fn create_folder(
    _on: E2eeOn,
    pool: &State<DbPool>,
    user: SetupComplete,
    id: &str,
    body: Json<FolderIn>,
) -> Result<Json<EntryOut>, AppError> {
    let c = container(pool.inner(), &user.0.id).await?;
    Ok(Json(
        entries::create_folder(pool.inner(), &user.0.id, &c, &id_of(id)?, &body).await?,
    ))
}

#[patch("/api/v1/e2ee/entries/<id>", format = "json", data = "<body>")]
pub async fn move_entry(
    _on: E2eeOn,
    pool: &State<DbPool>,
    user: SetupComplete,
    conditions: WriteConditions,
    id: &str,
    body: Json<MoveIn>,
) -> Result<Json<EntryOut>, AppError> {
    let c = container(pool.inner(), &user.0.id).await?;
    Ok(Json(
        entries::move_entry(pool.inner(), &c, &id_of(id)?, &conditions.0, &body).await?,
    ))
}

#[post("/api/v1/e2ee/entries/<id>/keys", format = "json", data = "<body>")]
pub async fn add_keys(
    _on: E2eeOn,
    pool: &State<DbPool>,
    user: SetupComplete,
    id: &str,
    body: Json<KeysIn>,
) -> Result<Json<EntryOut>, AppError> {
    let c = container(pool.inner(), &user.0.id).await?;
    Ok(Json(
        entries::add_keys(pool.inner(), &c, &id_of(id)?, &body).await?,
    ))
}

#[derive(Serialize)]
pub struct Deleted {
    /// `true`: in the trash; `false`: gone for good.
    pub trashed: bool,
    /// Entries removed for good (the entry and everything below it).
    pub removed: u64,
}

#[delete("/api/v1/e2ee/entries/<id>?<permanent>")]
pub async fn delete_entry(
    _on: E2eeOn,
    pool: &State<DbPool>,
    user: SetupComplete,
    conditions: WriteConditions,
    id: &str,
    permanent: Option<bool>,
) -> Result<Json<Deleted>, AppError> {
    let c = container(pool.inner(), &user.0.id).await?;
    let id = id_of(id)?;
    if permanent.unwrap_or(false) {
        let removed = entries::delete_forever(pool.inner(), &c, &id, &conditions.0).await?;
        return Ok(Json(Deleted {
            trashed: false,
            removed,
        }));
    }
    entries::trash(pool.inner(), &user.0.id, &c, &id, &conditions.0).await?;
    Ok(Json(Deleted {
        trashed: true,
        removed: 0,
    }))
}

#[post("/api/v1/e2ee/entries/<id>/restore", data = "<body>")]
pub async fn restore_entry(
    _on: E2eeOn,
    pool: &State<DbPool>,
    user: SetupComplete,
    id: &str,
    body: Option<Json<RestoreIn>>,
) -> Result<Json<EntryOut>, AppError> {
    let c = container(pool.inner(), &user.0.id).await?;
    let req = body.map(|b| b.into_inner()).unwrap_or_default();
    Ok(Json(
        entries::restore(pool.inner(), &c, &id_of(id)?, &req).await?,
    ))
}

#[get("/api/v1/e2ee/entries/<id>/versions")]
pub async fn history(
    _on: E2eeOn,
    pool: &State<DbPool>,
    user: SetupComplete,
    id: &str,
) -> Result<Json<History>, AppError> {
    let c = container(pool.inner(), &user.0.id).await?;
    Ok(Json(
        versions::history(pool.inner(), &c, &id_of(id)?).await?,
    ))
}

#[post("/api/v1/e2ee/entries/<id>/versions", format = "json", data = "<body>")]
pub async fn restore_version(
    _on: E2eeOn,
    pool: &State<DbPool>,
    user: SetupComplete,
    device: CurrentDevice,
    conditions: WriteConditions,
    id: &str,
    body: Json<CopyIn>,
) -> Result<Json<EntryOut>, AppError> {
    let c = container(pool.inner(), &user.0.id).await?;
    let ctx = CommitContext {
        user_id: &user.0.id,
        device_id: device.0.as_deref(),
        digest: [0; 32],
        precondition: &conditions.0,
    };
    Ok(Json(
        versions::restore(pool.inner(), &c, &ctx, &id_of(id)?, &body).await?,
    ))
}

#[post("/api/v1/e2ee/entries/<id>/files", format = "json", data = "<body>")]
pub async fn copy_file(
    _on: E2eeOn,
    pool: &State<DbPool>,
    user: SetupComplete,
    device: CurrentDevice,
    id: &str,
    body: Json<CopyFileIn>,
) -> Result<Json<EntryOut>, AppError> {
    let c = container(pool.inner(), &user.0.id).await?;
    let none = crate::services::conditions::Precondition::none();
    let ctx = CommitContext {
        user_id: &user.0.id,
        device_id: device.0.as_deref(),
        digest: [0; 32],
        precondition: &none,
    };
    Ok(Json(
        versions::copy_to_new_file(pool.inner(), &c, &ctx, &id_of(id)?, &body).await?,
    ))
}

#[derive(Serialize)]
pub struct Done {
    pub message: &'static str,
}

#[delete("/api/v1/e2ee/versions/<id>")]
pub async fn dismiss_version(
    _on: E2eeOn,
    pool: &State<DbPool>,
    user: SetupComplete,
    id: &str,
) -> Result<Json<Done>, AppError> {
    let c = container(pool.inner(), &user.0.id).await?;
    versions::dismiss(pool.inner(), &c, &id_of(id)?).await?;
    Ok(Json(Done {
        message: "Moved to the trash.",
    }))
}

/// Ciphertext of a version, whole or a range.
pub struct BlobBody {
    status: Status,
    length: u64,
    total: u64,
    range: Option<(u64, u64)>,
    version_id: String,
    sha256: String,
    body: Option<Reader>,
}

impl<'r> Responder<'r, 'static> for BlobBody {
    fn respond_to(self, _request: &'r Request<'_>) -> response::Result<'static> {
        let mut res = Response::build();
        res.status(self.status)
            .header(ContentType::Binary)
            .header(Header::new(
                "Content-Disposition",
                format!("attachment; filename=\"{}.ide1\"", self.version_id),
            ))
            .header(Header::new(
                "Content-Security-Policy",
                "sandbox; default-src 'none'",
            ))
            .header(Header::new("Accept-Ranges", "bytes"))
            .header(Header::new("ETag", format!("\"{}\"", self.version_id)));
        if let Some(bytes) = hex::decode(&self.sha256).ok().filter(|b| b.len() == 32) {
            res.header(Header::new(
                "Repr-Digest",
                format!("sha-256=:{}:", b64::encode(&bytes)),
            ));
        }
        match self.range {
            Some((start, end)) => {
                res.header(Header::new(
                    "Content-Range",
                    format!("bytes {start}-{}/{}", end - 1, self.total),
                ));
            }
            None if self.status == Status::RangeNotSatisfiable => {
                res.header(Header::new(
                    "Content-Range",
                    format!("bytes */{}", self.total),
                ));
            }
            None => {}
        }
        res.raw_header("Content-Length", self.length.to_string());
        if let Some(body) = self.body {
            res.streamed_body(body);
        }
        res.ok()
    }
}

#[get("/api/v1/e2ee/versions/<id>/blob")]
pub async fn version_blob(
    _on: E2eeOn,
    pool: &State<DbPool>,
    blobs: Blobs,
    user: SetupComplete,
    range: RangeHeader,
    id: &str,
) -> Result<BlobBody, AppError> {
    let c = container(pool.inner(), &user.0.id).await?;
    let id = id_of(id)?;
    let v = versions::version_in(&mut *pool.acquire().await?, &c, &id).await?;
    let (key, size): (String, i64) = sqlx::query_as("SELECT key, size FROM blobs WHERE id = ?")
        .bind(&v.blob_id)
        .fetch_one(pool.inner())
        .await?;
    let total = u64::try_from(size).unwrap_or(0);
    let (status, start, end) = match parse_range(range.0.as_deref(), total) {
        ByteRange::Full => (Status::Ok, 0, total),
        ByteRange::Partial(a, b) => (Status::PartialContent, a, b),
        ByteRange::Unsatisfiable => {
            return Ok(BlobBody {
                status: Status::RangeNotSatisfiable,
                length: 0,
                total,
                range: None,
                version_id: v.id,
                sha256: v.sha256,
                body: None,
            })
        }
    };
    let body = blobs
        .store()
        .read(&key, start, Some(end - start))
        .await
        .map_err(|e| AppError::Internal(format!("Reading a blob failed: {e}")))?;
    Ok(BlobBody {
        status,
        length: end - start,
        total,
        range: (status == Status::PartialContent).then_some((start, end)),
        version_id: v.id,
        sha256: v.sha256,
        body: Some(body),
    })
}

#[derive(Serialize)]
pub struct Trash {
    pub entries: Vec<EntryOut>,
}

#[get("/api/v1/e2ee/trash")]
pub async fn trash(
    _on: E2eeOn,
    pool: &State<DbPool>,
    user: SetupComplete,
) -> Result<Json<Trash>, AppError> {
    let c = container(pool.inner(), &user.0.id).await?;
    Ok(Json(Trash {
        entries: entries::trash_list(pool.inner(), &c).await?,
    }))
}

#[derive(Serialize)]
pub struct Emptied {
    pub deleted: u64,
}

#[delete("/api/v1/e2ee/trash")]
pub async fn empty_trash(
    _on: E2eeOn,
    pool: &State<DbPool>,
    user: SetupComplete,
) -> Result<Json<Emptied>, AppError> {
    let c = container(pool.inner(), &user.0.id).await?;
    Ok(Json(Emptied {
        deleted: entries::empty_trash(pool.inner(), &c).await?,
    }))
}

pub fn routes() -> Vec<Route> {
    routes![
        get_library,
        create_library,
        get_entry,
        children,
        create_folder,
        move_entry,
        add_keys,
        delete_entry,
        restore_entry,
        history,
        restore_version,
        copy_file,
        dismiss_version,
        version_blob,
        trash,
        empty_trash,
    ]
}
