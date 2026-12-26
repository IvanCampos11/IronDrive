//! Signing in with a recovery key v2, signed out (e2ee.md §11.1). `start`
//! and `open` are rate limited per client address together with the #118
//! recovery; `finish` has its own budget, so a finished recovery costs two
//! of the shared attempts.

use rocket::serde::json::Json;
use rocket::{Route, State};
use serde::{Deserialize, Serialize};

use super::limited;
use crate::config::AppConfig;
use crate::db::DbPool;
use crate::errors::AppError;
use crate::routes::recovery_keys::RECOVER_ATTEMPTS;
use crate::services::e2ee::recovery::{self, Challenge, FinishRequest, Opened};
use crate::services::e2ee::{b64, E2eeOn};
use crate::services::key_service;
use crate::services::rate_limit::{ClientIp, RateLimiter};
use crate::services::sign_out::SignedOut;
use crate::services::unlock_state::UnlockState;

fn attempt(limiter: &RateLimiter, ip: &ClientIp) -> Result<(), AppError> {
    limited(limiter, format!("recover:{}", ip.0), RECOVER_ATTEMPTS)
}

#[derive(Deserialize)]
pub struct StartRequest {
    pub username: String,
}

#[post("/api/v1/e2ee/recover/start", format = "json", data = "<body>")]
pub async fn start(
    _on: E2eeOn,
    pool: &State<DbPool>,
    config: &State<AppConfig>,
    rate_limiter: &State<RateLimiter>,
    client_ip: ClientIp,
    body: Json<StartRequest>,
) -> Result<Json<Challenge>, AppError> {
    attempt(rate_limiter, &client_ip)?;
    Ok(Json(
        recovery::start(pool.inner(), config.inner(), &body.username).await?,
    ))
}

#[derive(Deserialize)]
pub struct OpenRequest {
    pub challenge_id: String,
    /// The recovery key's signature over the challenge record.
    #[serde(with = "b64")]
    pub signature: Vec<u8>,
}

#[post("/api/v1/e2ee/recover/open", format = "json", data = "<body>")]
pub async fn open(
    _on: E2eeOn,
    pool: &State<DbPool>,
    rate_limiter: &State<RateLimiter>,
    client_ip: ClientIp,
    body: Json<OpenRequest>,
) -> Result<Json<Opened>, AppError> {
    attempt(rate_limiter, &client_ip)?;
    Ok(Json(
        recovery::open(pool.inner(), &body.challenge_id, &body.signature).await?,
    ))
}

#[derive(Serialize)]
pub struct Recovered {
    pub message: String,
    pub signed_out: SignedOut,
}

#[post("/api/v1/e2ee/recover/finish", format = "json", data = "<body>")]
pub async fn finish(
    _on: E2eeOn,
    pool: &State<DbPool>,
    unlock_state: &State<UnlockState>,
    rate_limiter: &State<RateLimiter>,
    client_ip: ClientIp,
    body: Json<FinishRequest>,
) -> Result<Json<Recovered>, AppError> {
    limited(
        rate_limiter,
        format!("recover-finish:{}", client_ip.0),
        RECOVER_ATTEMPTS,
    )?;
    let done = recovery::finish(pool.inner(), &body).await?;
    key_service::lock_user(pool.inner(), unlock_state.inner(), &done.user_id).await?;
    Ok(Json(Recovered {
        message: "Recovered. Sign in with your new password.".into(),
        signed_out: done.signed_out,
    }))
}

pub fn routes() -> Vec<Route> {
    routes![start, open, finish]
}
