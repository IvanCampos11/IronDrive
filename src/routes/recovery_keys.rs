//! API for recovery keys (see `services::recovery_keys`).
//!
//! - `GET  /api/v1/auth/recovery-key`               status
//! - `POST /api/v1/auth/recovery-key`               create or replace (shown once)
//! - `POST /api/v1/auth/recovery-key/check`         check a key
//! - `POST /api/v1/auth/recovery-key/revoke`        remove it
//! - `POST /api/v1/auth/recover`                    forgotten password (no sign-in)
//! - `GET  /api/v1/spaces/<id>/recovery-key`        space status (admins)
//! - `POST /api/v1/spaces/<id>/recovery-key`        create or replace (shown once)
//! - `POST /api/v1/spaces/<id>/recovery-key/revoke`
//! - `POST /api/v1/spaces/<id>/recover`             forgotten space password

use rocket::serde::json::Json;
use rocket::{Route, State};
use serde::{Deserialize, Serialize};

use crate::db::DbPool;
use crate::errors::AppError;
use crate::guards::setup_guard::SetupComplete;
use crate::guards::space_guard::SpaceAdmin;
use crate::services::key_service;
use crate::services::rate_limit::{ClientIp, RateLimiter};
use crate::services::recovery_keys::{
    self, RecoveryKey, RecoveryKeyStatus, OWNER_SPACE, OWNER_USER,
};
use crate::services::unlock_state::UnlockState;

use super::encryption::{UNLOCK_ATTEMPTS, UNLOCK_WINDOW_SECS};

/// Recovery attempts allowed per client address per window (signed out).
pub const RECOVER_ATTEMPTS: u32 = 10;

#[derive(Serialize)]
pub struct AccountRecoveryStatus {
    #[serde(flatten)]
    pub status: RecoveryKeyStatus,
    /// Whether this account can have one (password tiers only).
    pub available: bool,
}

#[derive(Serialize)]
pub struct NewRecoveryKey {
    /// Shown once: the server keeps no copy.
    pub recovery_key: String,
}

#[derive(Serialize)]
pub struct Message {
    pub message: String,
}

#[derive(Deserialize)]
pub struct PasswordBody {
    pub password: String,
}

#[derive(Deserialize)]
pub struct CheckBody {
    pub recovery_key: String,
}

#[derive(Deserialize)]
pub struct RecoverAccountBody {
    pub username: String,
    pub recovery_key: String,
    pub new_password: String,
    #[serde(default)]
    pub new_encryption_password: Option<String>,
}

#[derive(Deserialize)]
pub struct RecoverSpaceBody {
    pub recovery_key: String,
    pub new_password: String,
}

fn msg(m: &str) -> Json<Message> {
    Json(Message { message: m.into() })
}

fn shown_once(key: RecoveryKey) -> Json<NewRecoveryKey> {
    Json(NewRecoveryKey {
        recovery_key: key.to_display().to_string(),
    })
}

fn limited(limiter: &RateLimiter, key: String, attempts: u32) -> Result<(), AppError> {
    if limiter.check(&key, attempts, UNLOCK_WINDOW_SECS) {
        Ok(())
    } else {
        Err(AppError::RateLimited)
    }
}

pub async fn account_status(
    pool: &DbPool,
    user_id: &str,
) -> Result<AccountRecoveryStatus, AppError> {
    let available = key_service::find_user_keys(pool, user_id)
        .await?
        .is_some_and(|k| !k.is_server());
    Ok(AccountRecoveryStatus {
        status: recovery_keys::status(pool, OWNER_USER, user_id).await?,
        available,
    })
}

// ---------------------------------------------------------------------------
// Account
// ---------------------------------------------------------------------------

#[get("/api/v1/auth/recovery-key")]
pub async fn get_account(
    pool: &State<DbPool>,
    user: SetupComplete,
) -> Result<Json<AccountRecoveryStatus>, AppError> {
    Ok(Json(account_status(pool.inner(), &user.0.id).await?))
}

#[post("/api/v1/auth/recovery-key", format = "json", data = "<body>")]
pub async fn create_account(
    pool: &State<DbPool>,
    unlock_state: &State<UnlockState>,
    rate_limiter: &State<RateLimiter>,
    user: SetupComplete,
    body: Json<PasswordBody>,
) -> Result<Json<NewRecoveryKey>, AppError> {
    limited(
        rate_limiter,
        format!("unlock:{}", user.0.id),
        UNLOCK_ATTEMPTS,
    )?;
    let key = recovery_keys::create_for_user(
        pool.inner(),
        unlock_state.inner(),
        &user.0.id,
        &body.password,
    )
    .await?;
    Ok(shown_once(key))
}

#[post("/api/v1/auth/recovery-key/check", format = "json", data = "<body>")]
pub async fn check_account(
    pool: &State<DbPool>,
    rate_limiter: &State<RateLimiter>,
    user: SetupComplete,
    body: Json<CheckBody>,
) -> Result<Json<Message>, AppError> {
    limited(
        rate_limiter,
        format!("unlock:{}", user.0.id),
        UNLOCK_ATTEMPTS,
    )?;
    recovery_keys::check_for_user(pool.inner(), &user.0.id, &body.recovery_key).await?;
    Ok(msg("That's your recovery key."))
}

#[post("/api/v1/auth/recovery-key/revoke", format = "json", data = "<body>")]
pub async fn revoke_account(
    pool: &State<DbPool>,
    rate_limiter: &State<RateLimiter>,
    user: SetupComplete,
    body: Json<PasswordBody>,
) -> Result<Json<Message>, AppError> {
    limited(
        rate_limiter,
        format!("unlock:{}", user.0.id),
        UNLOCK_ATTEMPTS,
    )?;
    recovery_keys::revoke_for_user(pool.inner(), &user.0.id, &body.password).await?;
    Ok(msg("Recovery key removed."))
}

#[post("/api/v1/auth/recover", format = "json", data = "<body>")]
pub async fn recover_account(
    pool: &State<DbPool>,
    unlock_state: &State<UnlockState>,
    rate_limiter: &State<RateLimiter>,
    client_ip: ClientIp,
    body: Json<RecoverAccountBody>,
) -> Result<Json<Message>, AppError> {
    limited(
        rate_limiter,
        format!("recover:{}", client_ip.0),
        RECOVER_ATTEMPTS,
    )?;
    recovery_keys::recover_account(
        pool.inner(),
        unlock_state.inner(),
        &body.username,
        &body.recovery_key,
        &body.new_password,
        body.new_encryption_password.as_deref(),
    )
    .await?;
    Ok(msg("Password reset. Sign in with your new password."))
}

// ---------------------------------------------------------------------------
// Password-protected spaces (space admins)
// ---------------------------------------------------------------------------

#[get("/api/v1/spaces/<_id>/recovery-key")]
pub async fn get_space(
    pool: &State<DbPool>,
    _id: &str,
    admin: SpaceAdmin,
) -> Result<Json<RecoveryKeyStatus>, AppError> {
    Ok(Json(
        recovery_keys::status(pool.inner(), OWNER_SPACE, &admin.space.space.id).await?,
    ))
}

#[post("/api/v1/spaces/<_id>/recovery-key")]
pub async fn create_space(
    pool: &State<DbPool>,
    unlock_state: &State<UnlockState>,
    _id: &str,
    admin: SpaceAdmin,
) -> Result<Json<NewRecoveryKey>, AppError> {
    let key = recovery_keys::create_for_space(
        pool.inner(),
        unlock_state.inner(),
        &admin.space.space,
        &admin.user.id,
    )
    .await?;
    Ok(shown_once(key))
}

#[post("/api/v1/spaces/<_id>/recovery-key/revoke")]
pub async fn revoke_space(
    pool: &State<DbPool>,
    _id: &str,
    admin: SpaceAdmin,
) -> Result<Json<Message>, AppError> {
    recovery_keys::revoke_for_space(pool.inner(), &admin.space.space.id, &admin.user.id).await?;
    Ok(msg("Recovery key removed."))
}

#[post("/api/v1/spaces/<_id>/recover", format = "json", data = "<body>")]
pub async fn recover_space(
    pool: &State<DbPool>,
    unlock_state: &State<UnlockState>,
    rate_limiter: &State<RateLimiter>,
    _id: &str,
    admin: SpaceAdmin,
    body: Json<RecoverSpaceBody>,
) -> Result<Json<Message>, AppError> {
    limited(
        rate_limiter,
        format!("space-unlock:{}:{}", admin.space.space.id, admin.user.id),
        UNLOCK_ATTEMPTS,
    )?;
    recovery_keys::recover_space(
        pool.inner(),
        unlock_state.inner(),
        &admin.space.space,
        &admin.user.id,
        &body.recovery_key,
        &body.new_password,
    )
    .await?;
    Ok(msg("Space password reset. Members need the new password."))
}

pub fn routes() -> Vec<Route> {
    routes![
        get_account,
        create_account,
        check_account,
        revoke_account,
        recover_account,
        get_space,
        create_space,
        revoke_space,
        recover_space,
    ]
}
