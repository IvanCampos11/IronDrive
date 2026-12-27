//! `/api/v1/devices`: per-device tokens (#100).

use rocket::serde::json::Json;
use rocket::Route;
use rocket::State;
use serde::{Deserialize, Serialize};

use crate::db::DbPool;
use crate::errors::AppError;
use crate::guards::auth_guard::{AuthenticatedUser, CurrentDevice};
use crate::guards::caller_token::CallerToken;
use crate::routes::encryption::{UNLOCK_ATTEMPTS, UNLOCK_WINDOW_SECS};
use crate::services::devices::{self, DeviceView};
use crate::services::e2ee::reauth::{self, Action, Reauth};
use crate::services::rate_limit::RateLimiter;
use crate::services::sign_out::{self, SignedOut};
use crate::services::unlock_state::UnlockState;
use crate::services::{auth_service, key_service};

#[derive(Deserialize)]
pub struct DeviceNameRequest {
    pub name: String,
}

#[derive(Deserialize)]
pub struct CreateDeviceRequest {
    pub name: String,
    /// The login password, so a stolen session can't make a lasting token.
    pub password: String,
}

#[derive(Serialize)]
pub struct DeviceListResponse {
    pub devices: Vec<DeviceView>,
}

#[derive(Serialize)]
pub struct CreatedDeviceResponse {
    pub device: DeviceView,
    /// The device's token. Shown only here; store it on the device.
    pub token: String,
}

#[derive(Serialize)]
pub struct RevokedResponse {
    pub message: String,
}

/// GET /api/v1/devices — the caller's devices, most recently used first.
#[get("/api/v1/devices")]
pub async fn list_devices(
    pool: &State<DbPool>,
    user: AuthenticatedUser,
    current: CurrentDevice,
) -> Result<Json<DeviceListResponse>, AppError> {
    let devices = devices::list(pool.inner(), &user.0.id)
        .await?
        .into_iter()
        .map(|d| d.view(current.0.as_deref()))
        .collect();
    Ok(Json(DeviceListResponse { devices }))
}

/// POST /api/v1/devices — make a device token. Only from a signed-in
/// session, not from another device's token, and with the login password.
#[post("/api/v1/devices", format = "json", data = "<body>")]
pub async fn create_device(
    pool: &State<DbPool>,
    rate_limiter: &State<RateLimiter>,
    user: AuthenticatedUser,
    current: CurrentDevice,
    body: Json<CreateDeviceRequest>,
) -> Result<Json<CreatedDeviceResponse>, AppError> {
    if current.0.is_some() {
        return Err(AppError::Forbidden);
    }
    devices::valid_name(&body.name)?;
    if !rate_limiter.check(
        &format!("unlock:{}", user.0.id),
        UNLOCK_ATTEMPTS,
        UNLOCK_WINDOW_SECS,
    ) {
        return Err(AppError::RateLimited);
    }
    auth_service::verify_user_password(pool.inner(), &user.0.id, &body.password).await?;
    let (device, token) =
        devices::create(pool.inner(), &user.0.id, &body.name, devices::VIA_SETTINGS).await?;
    Ok(Json(CreatedDeviceResponse {
        device: device.view(None),
        token,
    }))
}

/// PUT /api/v1/devices/<id> — rename a device.
#[put("/api/v1/devices/<id>", format = "json", data = "<body>")]
pub async fn rename_device(
    pool: &State<DbPool>,
    user: AuthenticatedUser,
    current: CurrentDevice,
    id: &str,
    body: Json<DeviceNameRequest>,
) -> Result<Json<DeviceView>, AppError> {
    let device = devices::rename(pool.inner(), &user.0.id, id, &body.name).await?;
    Ok(Json(device.view(current.0.as_deref())))
}

/// DELETE /api/v1/devices/<id> — revoke a device. Its token stops working
/// at once and gets `401 token_revoked` from then on. Removing another
/// device that holds an E2EE slot needs the password or a recovery-key
/// proof in the body (`services::e2ee::reauth`).
#[delete("/api/v1/devices/<id>", data = "<body>")]
pub async fn revoke_device(
    pool: &State<DbPool>,
    unlock_state: &State<UnlockState>,
    rate_limiter: &State<RateLimiter>,
    user: AuthenticatedUser,
    current: CurrentDevice,
    id: &str,
    body: Option<Json<Reauth>>,
) -> Result<Json<RevokedResponse>, AppError> {
    if current.0.as_deref() != Some(id) && reauth::holds_slot(pool.inner(), &user.0.id, id).await? {
        reauth::confirm(
            pool.inner(),
            rate_limiter.inner(),
            &user.0.id,
            body.as_deref(),
            &Action::RemoveDevice(id.to_string()),
        )
        .await?;
    }
    devices::revoke(pool.inner(), &user.0.id, id).await?;
    key_service::lock_if_no_sessions(pool.inner(), unlock_state.inner(), &user.0.id).await?;
    Ok(Json(RevokedResponse {
        message: "Device signed out.".into(),
    }))
}

/// POST /api/v1/devices/sign-out-others — end every other session and
/// revoke every device token except the one making the request. Needs a
/// session: a device token can't sign out everything else. If another
/// device holds an E2EE slot, the body needs the password or a
/// recovery-key proof.
#[post("/api/v1/devices/sign-out-others", data = "<body>")]
pub async fn sign_out_others(
    pool: &State<DbPool>,
    rate_limiter: &State<RateLimiter>,
    user: AuthenticatedUser,
    current: CurrentDevice,
    caller: CallerToken,
    body: Option<Json<Reauth>>,
) -> Result<Json<SignedOut>, AppError> {
    if current.0.is_some() {
        return Err(AppError::Forbidden);
    }
    if reauth::others_hold_slots(pool.inner(), &user.0.id, caller.0.as_deref()).await? {
        reauth::confirm(
            pool.inner(),
            rate_limiter.inner(),
            &user.0.id,
            body.as_deref(),
            &Action::SignOutOthers,
        )
        .await?;
    }
    Ok(Json(
        sign_out::others(pool.inner(), &user.0.id, caller.0.as_deref()).await?,
    ))
}

pub fn routes() -> Vec<Route> {
    routes![
        list_devices,
        create_device,
        rename_device,
        revoke_device,
        sign_out_others
    ]
}
