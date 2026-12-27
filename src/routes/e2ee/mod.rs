//! End-to-end encrypted accounts (docs/design/e2ee.md §11, §17). All of it
//! answers `404` unless the server runs with `IRONDRIVE_E2EE_DEV=1`.
//!
//! - `POST   /api/v1/auth/prelogin`          KDF version and salt (no sign-in)
//! - `GET    /api/v1/e2ee/account`           the account's keys and slots
//! - `POST   /api/v1/e2ee/account`           turn on E2EE
//! - `POST   /api/v1/e2ee/slots`             password slot on, add or replace the recovery key
//! - `DELETE /api/v1/e2ee/slots/<id>`        password slot off, remove the recovery key
//! - `POST   /api/v1/e2ee/no-recovery`       record "no recovery"
//! - `POST   /api/v1/e2ee/password`          change the password
//! - `GET    /api/v1/e2ee/security-log`      the account's security log
//! - `GET    /api/v1/users/<id>/keys`        anyone's public bundles
//! - `POST   /api/v1/e2ee/recover/{start,open,finish}`  recovery key (no sign-in)
//! - `POST   /api/v1/e2ee/reauth`            a challenge for the recovery key, to confirm removing a device
//! - pairing, approving and "Secure my account": `devices.rs`
//! - the E2EE library, entries, versions and the trash: `files.rs`
//! - uploads: `uploads.rs`
//!
//! Requests that change key rows also refresh the account's keyring object
//! in the blob store (`services::e2ee::keyring`).

mod devices;
mod files;
mod recovery;
mod uploads;

use rocket::serde::json::Json;
use rocket::{Route, State};
use serde::{Deserialize, Serialize};

use crate::config::AppConfig;
use crate::db::DbPool;
use crate::errors::AppError;
use crate::guards::auth_guard::{AuthenticatedUser, CurrentDevice};
use crate::guards::caller_token::CallerToken;
use crate::guards::setup_guard::SetupComplete;
use crate::routes::encryption::{UNLOCK_ATTEMPTS, UNLOCK_WINDOW_SECS};
use crate::services::blobs::Blobs;
use crate::services::e2ee::account::{self, AccountState, NoRecoveryRequest, SetupRequest};
use crate::services::e2ee::events::{self, SecurityEvent};
use crate::services::e2ee::login::{self, Prelogin};
use crate::services::e2ee::password::{self, ChangeRequest};
use crate::services::e2ee::reauth;
use crate::services::e2ee::slots::{self, AddRequest, RemoveRequest};
use crate::services::e2ee::{keyring, E2eeOn};
use crate::services::rate_limit::{ClientIp, RateLimiter};
use crate::services::sign_out::SignedOut;

/// Prelogin answers per client address per window.
pub const PRELOGIN_ATTEMPTS: u32 = 30;

pub(crate) fn limited(limiter: &RateLimiter, key: String, attempts: u32) -> Result<(), AppError> {
    if limiter.check(&key, attempts, UNLOCK_WINDOW_SECS) {
        Ok(())
    } else {
        Err(AppError::RateLimited)
    }
}

/// Requests that re-check the login password share the unlock budget.
fn password_attempt(limiter: &RateLimiter, user_id: &str) -> Result<(), AppError> {
    limited(limiter, format!("unlock:{user_id}"), UNLOCK_ATTEMPTS)
}

#[derive(Deserialize)]
pub struct PreloginRequest {
    pub username: String,
}

/// POST /api/v1/auth/prelogin — the KDF version and salt to sign in with.
/// Every username gets an answer of the same shape.
#[post("/api/v1/auth/prelogin", format = "json", data = "<body>")]
pub async fn prelogin(
    _on: E2eeOn,
    pool: &State<DbPool>,
    config: &State<AppConfig>,
    rate_limiter: &State<RateLimiter>,
    client_ip: ClientIp,
    body: Json<PreloginRequest>,
) -> Result<Json<Prelogin>, AppError> {
    limited(
        rate_limiter,
        format!("prelogin:{}", client_ip.0),
        PRELOGIN_ATTEMPTS,
    )?;
    Ok(Json(
        login::prelogin(pool.inner(), config.inner(), &body.username).await?,
    ))
}

#[get("/api/v1/e2ee/account")]
pub async fn get_account(
    _on: E2eeOn,
    pool: &State<DbPool>,
    user: SetupComplete,
) -> Result<Json<AccountState>, AppError> {
    Ok(Json(account::state(pool.inner(), &user.0.id).await?))
}

#[post("/api/v1/e2ee/account", format = "json", data = "<body>")]
#[allow(clippy::too_many_arguments)]
pub async fn setup_account(
    _on: E2eeOn,
    pool: &State<DbPool>,
    blobs: Blobs,
    rate_limiter: &State<RateLimiter>,
    user: SetupComplete,
    current: CurrentDevice,
    body: Json<SetupRequest>,
) -> Result<Json<AccountState>, AppError> {
    password_attempt(rate_limiter, &user.0.id)?;
    let state = account::setup(pool.inner(), &user.0.id, current.0.as_deref(), &body).await?;
    keyring::refresh_quietly(pool.inner(), blobs.store(), &user.0.id).await;
    Ok(Json(state))
}

#[post("/api/v1/e2ee/slots", format = "json", data = "<body>")]
pub async fn add_slot(
    _on: E2eeOn,
    pool: &State<DbPool>,
    blobs: Blobs,
    rate_limiter: &State<RateLimiter>,
    user: SetupComplete,
    body: Json<AddRequest>,
) -> Result<Json<AccountState>, AppError> {
    password_attempt(rate_limiter, &user.0.id)?;
    slots::add(pool.inner(), &user.0.id, &body).await?;
    keyring::refresh_quietly(pool.inner(), blobs.store(), &user.0.id).await;
    Ok(Json(account::state(pool.inner(), &user.0.id).await?))
}

#[delete("/api/v1/e2ee/slots/<id>", format = "json", data = "<body>")]
#[allow(clippy::too_many_arguments)]
pub async fn remove_slot(
    _on: E2eeOn,
    pool: &State<DbPool>,
    blobs: Blobs,
    rate_limiter: &State<RateLimiter>,
    user: SetupComplete,
    id: &str,
    body: Json<RemoveRequest>,
) -> Result<Json<AccountState>, AppError> {
    password_attempt(rate_limiter, &user.0.id)?;
    slots::remove(pool.inner(), &user.0.id, id, &body).await?;
    keyring::refresh_quietly(pool.inner(), blobs.store(), &user.0.id).await;
    Ok(Json(account::state(pool.inner(), &user.0.id).await?))
}

#[post("/api/v1/e2ee/no-recovery", format = "json", data = "<body>")]
pub async fn no_recovery(
    _on: E2eeOn,
    pool: &State<DbPool>,
    rate_limiter: &State<RateLimiter>,
    user: SetupComplete,
    body: Json<NoRecoveryRequest>,
) -> Result<Json<AccountState>, AppError> {
    password_attempt(rate_limiter, &user.0.id)?;
    account::record_no_recovery(pool.inner(), &user.0.id, &body).await?;
    Ok(Json(account::state(pool.inner(), &user.0.id).await?))
}

#[derive(Serialize)]
pub struct PasswordChanged {
    pub message: String,
    pub signed_out: SignedOut,
}

#[post("/api/v1/e2ee/password", format = "json", data = "<body>")]
#[allow(clippy::too_many_arguments)]
pub async fn change_password(
    _on: E2eeOn,
    pool: &State<DbPool>,
    blobs: Blobs,
    rate_limiter: &State<RateLimiter>,
    user: SetupComplete,
    caller: CallerToken,
    body: Json<ChangeRequest>,
) -> Result<Json<PasswordChanged>, AppError> {
    password_attempt(rate_limiter, &user.0.id)?;
    let signed_out = password::change(pool.inner(), &user.0.id, caller.0.as_deref(), &body).await?;
    keyring::refresh_quietly(pool.inner(), blobs.store(), &user.0.id).await;
    Ok(Json(PasswordChanged {
        message: "Password changed.".into(),
        signed_out,
    }))
}

#[derive(Serialize)]
pub struct SecurityLog {
    pub events: Vec<SecurityEvent>,
}

#[get("/api/v1/e2ee/security-log")]
pub async fn security_log(
    _on: E2eeOn,
    pool: &State<DbPool>,
    user: SetupComplete,
) -> Result<Json<SecurityLog>, AppError> {
    Ok(Json(SecurityLog {
        events: events::list(pool.inner(), &user.0.id).await?,
    }))
}

/// POST /api/v1/e2ee/reauth — a challenge to sign with the recovery key
/// instead of sending the password, when removing another device that can
/// open the account's files (`services::e2ee::reauth`). It confirms only
/// the action in the body. `404` without a recovery key.
#[post("/api/v1/e2ee/reauth", format = "json", data = "<body>")]
pub async fn reauth_challenge(
    _on: E2eeOn,
    pool: &State<DbPool>,
    rate_limiter: &State<RateLimiter>,
    user: AuthenticatedUser,
    body: Json<reauth::ChallengeRequest>,
) -> Result<Json<reauth::Challenge>, AppError> {
    let action = body.action()?;
    password_attempt(rate_limiter.inner(), &user.0.id)?;
    Ok(Json(
        reauth::start(pool.inner(), &user.0.id, &action).await?,
    ))
}

/// GET /api/v1/users/<id>/keys — an account's public bundles, for sealing
/// to it and showing its safety code. `404` for accounts without E2EE.
#[get("/api/v1/users/<id>/keys")]
pub async fn user_keys(
    _on: E2eeOn,
    pool: &State<DbPool>,
    _user: AuthenticatedUser,
    id: &str,
) -> Result<Json<account::PublicKeysOut>, AppError> {
    Ok(Json(account::public_keys(pool.inner(), id).await?))
}

pub fn routes() -> Vec<Route> {
    let mut all = routes![
        prelogin,
        get_account,
        setup_account,
        add_slot,
        remove_slot,
        no_recovery,
        change_password,
        security_log,
        user_keys,
        reauth_challenge,
    ];
    all.extend(devices::routes());
    all.extend(recovery::routes());
    all.extend(files::routes());
    all.extend(uploads::routes());
    all
}
