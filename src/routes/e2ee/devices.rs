//! E2EE devices (e2ee.md §11.2, §10.4).
//!
//! - `POST /api/v1/devices/<id>/commit`   the pending device commits to its keys
//! - `POST /api/v1/devices/<id>/nonce`    an approving client's random N
//! - `POST /api/v1/devices/<id>/reveal`   the pending device reveals keys and R
//! - `GET  /api/v1/devices/<id>/pairing`  both sides poll
//! - `POST /api/v1/devices/<id>/approve`  certificate and slot, from the
//!   approving client, or from the device itself
//! - `POST /api/v1/e2ee/account/rotate`   "Remove and secure my account"

use rocket::serde::json::Json;
use rocket::{Route, State};
use serde::Serialize;

use super::{limited, password_attempt};
use crate::db::DbPool;
use crate::errors::AppError;
use crate::guards::auth_guard::AuthenticatedUser;
use crate::guards::caller_token::CallerToken;
use crate::guards::device_token::DeviceToken;
use crate::guards::setup_guard::SetupComplete;
use crate::services::blobs::Blobs;
use crate::services::e2ee::account::{self, AccountState};
use crate::services::e2ee::devices::{self, ApproveRequest, Approver};
use crate::services::e2ee::pairing::{
    self, CommitRequest, NonceRequest, PairingOut, RevealRequest, Started,
};
use crate::services::e2ee::rotate::{self, RotateRequest};
use crate::services::e2ee::{keyring, E2eeOn};
use crate::services::rate_limit::RateLimiter;

/// Pairing attempts per device per window: each one is a single guess for a
/// server in the middle.
pub const PAIRING_ATTEMPTS: u32 = 10;
/// Pairing attempts per account per window, over all its pending devices,
/// so signing in again as more devices doesn't buy more attempts (or more
/// "Approve?" prompts on the account's other devices).
pub const PAIRING_ACCOUNT_ATTEMPTS: u32 = 20;

#[derive(Serialize)]
pub struct Message {
    pub message: String,
}

fn msg(m: &str) -> Json<Message> {
    Json(Message { message: m.into() })
}

/// The pending device itself.
fn own_pending(device: &DeviceToken, id: &str) -> Result<(), AppError> {
    if device.device_id != id || !device.pending {
        return Err(AppError::Forbidden);
    }
    Ok(())
}

#[post("/api/v1/devices/<id>/commit", format = "json", data = "<body>")]
pub async fn commit(
    _on: E2eeOn,
    pool: &State<DbPool>,
    rate_limiter: &State<RateLimiter>,
    device: DeviceToken,
    id: &str,
    body: Json<CommitRequest>,
) -> Result<Json<Started>, AppError> {
    own_pending(&device, id)?;
    limited(rate_limiter, format!("pairing:{id}"), PAIRING_ATTEMPTS)?;
    limited(
        rate_limiter,
        format!("pairing-user:{}", device.user_id),
        PAIRING_ACCOUNT_ATTEMPTS,
    )?;
    Ok(Json(
        pairing::commit(pool.inner(), &device.user_id, id, &body).await?,
    ))
}

#[post("/api/v1/devices/<id>/nonce", format = "json", data = "<body>")]
pub async fn nonce(
    _on: E2eeOn,
    pool: &State<DbPool>,
    user: AuthenticatedUser,
    caller: CallerToken,
    id: &str,
    body: Json<NonceRequest>,
) -> Result<Json<Message>, AppError> {
    let approver = caller.0.ok_or(AppError::Unauthorized)?;
    pairing::nonce(pool.inner(), &user.0.id, id, &approver, &body).await?;
    Ok(msg("Waiting for the new device."))
}

#[post("/api/v1/devices/<id>/reveal", format = "json", data = "<body>")]
pub async fn reveal(
    _on: E2eeOn,
    pool: &State<DbPool>,
    device: DeviceToken,
    id: &str,
    body: Json<RevealRequest>,
) -> Result<Json<Message>, AppError> {
    own_pending(&device, id)?;
    pairing::reveal(pool.inner(), &device.user_id, id, &body).await?;
    Ok(msg("Compare the digits on both screens."))
}

#[get("/api/v1/devices/<id>/pairing")]
pub async fn get_pairing(
    _on: E2eeOn,
    pool: &State<DbPool>,
    device: Option<DeviceToken>,
    user: Option<AuthenticatedUser>,
    id: &str,
) -> Result<Json<PairingOut>, AppError> {
    let user_id = match (device, user) {
        (Some(d), _) if d.device_id == id => d.user_id,
        (_, Some(u)) => u.0.id,
        _ => return Err(AppError::Unauthorized),
    };
    Ok(Json(pairing::get(pool.inner(), &user_id, id).await?))
}

#[post("/api/v1/devices/<id>/approve", format = "json", data = "<body>")]
#[allow(clippy::too_many_arguments)]
pub async fn approve(
    _on: E2eeOn,
    pool: &State<DbPool>,
    blobs: Blobs,
    device: Option<DeviceToken>,
    user: Option<AuthenticatedUser>,
    caller: CallerToken,
    id: &str,
    body: Json<ApproveRequest>,
) -> Result<Json<Message>, AppError> {
    let token_hash = caller.0.unwrap_or_default();
    let (user_id, approver) = match (device, user) {
        (Some(d), _) if d.device_id == id => (d.user_id, Approver::Itself),
        (_, Some(u)) if !token_hash.is_empty() => (
            u.0.id,
            Approver::Paired {
                token_hash: &token_hash,
            },
        ),
        _ => return Err(AppError::Unauthorized),
    };
    devices::approve(pool.inner(), &user_id, id, approver, &body).await?;
    keyring::refresh_quietly(pool.inner(), blobs.store(), &user_id).await;
    Ok(msg("Device approved."))
}

#[post("/api/v1/e2ee/account/rotate", format = "json", data = "<body>")]
pub async fn rotate_account(
    _on: E2eeOn,
    pool: &State<DbPool>,
    blobs: Blobs,
    rate_limiter: &State<RateLimiter>,
    user: SetupComplete,
    body: Json<RotateRequest>,
) -> Result<Json<AccountState>, AppError> {
    password_attempt(rate_limiter, &user.0.id)?;
    rotate::rotate(pool.inner(), &user.0.id, &body).await?;
    keyring::refresh_quietly(pool.inner(), blobs.store(), &user.0.id).await;
    Ok(Json(account::state(pool.inner(), &user.0.id).await?))
}

pub fn routes() -> Vec<Route> {
    routes![commit, nonce, reveal, get_pairing, approve, rotate_account]
}
