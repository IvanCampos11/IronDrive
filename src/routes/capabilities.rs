//! `GET /api/v1/capabilities`: what this server supports, so clients check
//! for a feature instead of comparing version numbers (e2ee.md §17).
//!
//! Needs no sign-in: apps call it when the user types a server address.
//! A feature is listed only when the server has it; clients must ignore
//! features they don't know. Each feature is an object with a `version`
//! (bumped when its behaviour grows in a way clients may want to check) and
//! any limits a client needs. End-to-end encryption is `features.e2ee`
//! (e2ee.md §17), listed only while it's switched on (`IRONDRIVE_E2EE_DEV=1`
//! until slice 4).

use rocket::serde::json::Json;
use rocket::{Route, State};
use serde::Serialize;

use crate::config::AppConfig;
use crate::services::e2ee::E2eeFlag;
use crate::services::{change_feed, changes};

/// The `/api/v1` in every route. Goes up only with a breaking API change.
pub const API_VERSION: u32 = 1;

#[derive(Debug, Serialize)]
pub struct Capabilities {
    pub server: &'static str,
    pub version: &'static str,
    pub api_version: u32,
    pub features: Features,
    pub limits: Limits,
}

#[derive(Debug, Serialize)]
pub struct Features {
    /// Permanent entry IDs and the `/api/v1/files/<id>` routes.
    pub stable_ids: Feature,
    /// Etags, `If-Match` / `If-None-Match`, conflict copies.
    pub conditional_writes: Feature,
    pub change_feed: ChangeFeed,
    /// Per-device tokens, `401 token_revoked`.
    pub device_tokens: Feature,
    /// Recovery keys for password-protected accounts and spaces.
    pub recovery_keys: Feature,
    pub chunked_uploads: ChunkedUploads,
    /// Deleted spaces stay restorable from the trash for a while.
    pub deleted_spaces: Retention,
    /// End-to-end encrypted accounts (beta).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub e2ee: Option<E2ee>,
}

/// What the E2EE clients need to know before they write anything: the
/// formats, KEMs and signature algorithms this server accepts.
#[derive(Debug, Serialize)]
pub struct E2ee {
    pub version: u32,
    pub beta: bool,
    pub formats: [&'static str; 1],
    /// HPKE KEM IDs: X-Wing (`0x647a`).
    pub kems: [u16; 1],
    /// `sig_alg` values: Ed25519.
    pub sig_algs: [u8; 1],
    /// The E2EE library and its uploads (slice 4).
    pub files: E2eeFiles,
}

#[derive(Debug, Serialize)]
pub struct E2eeFiles {
    pub version: u32,
    /// Transport chunk size of `PUT /api/v1/e2ee/uploads/<id>/chunks/<index>`.
    pub chunk_size_bytes: u64,
    /// Largest blob (ciphertext) an upload may declare.
    pub max_bytes: u64,
    /// How long an unfinished upload, or a staged blob after `name_taken`,
    /// is kept.
    pub staged_hours: i64,
}

fn e2ee_v1(config: &AppConfig) -> E2ee {
    E2ee {
        version: 1,
        beta: true,
        formats: ["IDE1"],
        kems: [0x647a],
        sig_algs: [1],
        files: E2eeFiles {
            version: 1,
            chunk_size_bytes: config.chunk_size_bytes,
            max_bytes: crate::services::e2ee::uploads::max_size(config),
            staged_hours: crate::services::e2ee::uploads::EXPIRY_HOURS,
        },
    }
}

#[derive(Debug, Serialize)]
pub struct Feature {
    pub version: u32,
}

const V1: Feature = Feature { version: 1 };

#[derive(Debug, Serialize)]
pub struct ChangeFeed {
    pub version: u32,
    pub max_limit: i64,
    pub max_wait_secs: u64,
    pub retention_days: i64,
}

#[derive(Debug, Serialize)]
pub struct ChunkedUploads {
    pub version: u32,
    pub chunk_size_bytes: u64,
    pub max_parallel_chunks: u32,
    pub expiry_hours: u64,
}

#[derive(Debug, Serialize)]
pub struct Retention {
    pub version: u32,
    /// Days before a deleted item is removed for good; 0 means never.
    pub retention_days: u64,
}

#[derive(Debug, Serialize)]
pub struct Limits {
    /// Largest file, through chunked upload.
    pub max_upload_bytes: u64,
    /// Largest body for the single-request upload routes.
    pub max_direct_upload_bytes: u64,
}

pub fn capabilities(config: &AppConfig, e2ee: bool) -> Capabilities {
    Capabilities {
        server: "IronDrive",
        version: env!("CARGO_PKG_VERSION"),
        api_version: API_VERSION,
        features: Features {
            stable_ids: V1,
            conditional_writes: V1,
            change_feed: ChangeFeed {
                version: 1,
                max_limit: change_feed::MAX_LIMIT,
                max_wait_secs: change_feed::MAX_WAIT_SECS,
                retention_days: changes::RETENTION_DAYS,
            },
            device_tokens: V1,
            recovery_keys: V1,
            chunked_uploads: ChunkedUploads {
                version: 1,
                chunk_size_bytes: config.chunk_size_bytes,
                max_parallel_chunks: config.max_parallel_chunks,
                expiry_hours: config.chunk_upload_expiry_hours,
            },
            deleted_spaces: Retention {
                version: 1,
                retention_days: config.trash_retention_days,
            },
            e2ee: e2ee.then(|| e2ee_v1(config)),
        },
        limits: Limits {
            max_upload_bytes: config.max_upload_bytes,
            max_direct_upload_bytes: config.direct_upload_limit(),
        },
    }
}

/// GET /api/v1/capabilities — server version, API version and features.
#[get("/api/v1/capabilities")]
pub async fn get_capabilities(
    pool: &State<crate::db::DbPool>,
    config: &State<AppConfig>,
    e2ee: E2eeFlag,
) -> Result<Json<Capabilities>, crate::errors::AppError> {
    let config = crate::services::settings::effective(pool.inner(), config.inner()).await?;
    Ok(Json(capabilities(&config, e2ee.0)))
}

pub fn routes() -> Vec<Route> {
    routes![get_capabilities]
}
