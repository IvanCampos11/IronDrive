//! Settings › Devices (#100): make a sign-in token for an app, sign a
//! device out, or sign out everywhere except this browser. A new token is rendered straight into the response (never
//! through a flash cookie or a redirect) and marked `no-store`.

// Flash<Redirect> on both sides, as in the other page handlers.
#![allow(clippy::result_large_err)]

use rocket::form::Form;
use rocket::http::{CookieJar, Header};
use rocket::response::{Flash, Redirect};
use rocket::{Route, State};
use rocket_dyn_templates::{context, Template};

use crate::db::DbPool;
use crate::errors::AppError;
use crate::guards::caller_token::CallerToken;
use crate::guards::csrf_guard::{ensure_csrf_token, validate_csrf};
use crate::guards::SessionSetupComplete;
use crate::routes::encryption::{UNLOCK_ATTEMPTS, UNLOCK_WINDOW_SECS};
use crate::services::e2ee::reauth::{self, Action, Reauth};
use crate::services::rate_limit::RateLimiter;
use crate::services::{auth_service, devices, sign_out};

const DEVICES: &str = "/settings#devices";

/// A page that must not be cached (it shows a token).
#[derive(Responder)]
pub struct NoStore {
    inner: Template,
    cache: Header<'static>,
}

fn back(e: AppError) -> Flash<Redirect> {
    let message = match e {
        AppError::BadPassphrase => "That password isn't right.".into(),
        e => e.client_message(),
    };
    Flash::error(Redirect::to(DEVICES), message)
}

fn csrf(cookies: &CookieJar<'_>, token: &str) -> Result<(), Flash<Redirect>> {
    validate_csrf(cookies, token)
        .map_err(|_| back(AppError::Validation("Please try again.".into())))
}

#[derive(FromForm)]
pub struct NewDeviceForm {
    pub csrf_token: String,
    pub name: String,
    pub current_password: String,
}

/// Signing devices out. The password is needed when one of them can open
/// the account's E2EE files (`services::e2ee::reauth`).
#[derive(FromForm)]
pub struct SignOutForm {
    pub csrf_token: String,
    pub current_password: Option<String>,
}

impl SignOutForm {
    fn reauth(&self) -> Reauth {
        Reauth {
            password: self.current_password.clone().filter(|p| !p.is_empty()),
            recovery_proof: None,
        }
    }
}

/// POST /settings/devices — make a device token; shows it once.
#[post("/settings/devices", data = "<form>")]
pub async fn create_device(
    pool: &State<DbPool>,
    rate_limiter: &State<RateLimiter>,
    cookies: &CookieJar<'_>,
    user: SessionSetupComplete,
    form: Form<NewDeviceForm>,
) -> Result<NoStore, Flash<Redirect>> {
    csrf(cookies, &form.csrf_token)?;
    devices::valid_name(&form.name).map_err(back)?;
    if !rate_limiter.check(
        &format!("unlock:{}", user.0.id),
        UNLOCK_ATTEMPTS,
        UNLOCK_WINDOW_SECS,
    ) {
        return Err(back(AppError::RateLimited));
    }
    auth_service::verify_user_password(pool.inner(), &user.0.id, &form.current_password)
        .await
        .map_err(back)?;
    let (device, token) =
        devices::create(pool.inner(), &user.0.id, &form.name, devices::VIA_SETTINGS)
            .await
            .map_err(back)?;
    Ok(NoStore {
        inner: Template::render(
            "settings/device_token",
            context! {
                user: &user.0.username,
                csrf_token: ensure_csrf_token(cookies),
                current_path: "settings",
                name: &device.name,
                token: token,
                back_url: DEVICES,
            },
        ),
        cache: Header::new("Cache-Control", "no-store"),
    })
}

/// POST /settings/devices/<id>/revoke — sign a device out.
#[post("/settings/devices/<id>/revoke", data = "<form>")]
pub async fn revoke_device(
    pool: &State<DbPool>,
    rate_limiter: &State<RateLimiter>,
    cookies: &CookieJar<'_>,
    user: SessionSetupComplete,
    id: &str,
    form: Form<SignOutForm>,
) -> Result<Flash<Redirect>, Flash<Redirect>> {
    csrf(cookies, &form.csrf_token)?;
    if reauth::holds_slot(pool.inner(), &user.0.id, id)
        .await
        .map_err(back)?
    {
        reauth::confirm(
            pool.inner(),
            rate_limiter,
            &user.0.id,
            Some(&form.reauth()),
            &Action::RemoveDevice(id.to_string()),
        )
        .await
        .map_err(back)?;
    }
    devices::revoke(pool.inner(), &user.0.id, id)
        .await
        .map_err(back)?;
    Ok(Flash::success(
        Redirect::to(DEVICES),
        "The device was signed out.",
    ))
}

/// POST /settings/devices/sign-out-others — end every other session and
/// revoke every device token; this browser stays signed in.
#[post("/settings/devices/sign-out-others", data = "<form>")]
pub async fn sign_out_others(
    pool: &State<DbPool>,
    rate_limiter: &State<RateLimiter>,
    cookies: &CookieJar<'_>,
    user: SessionSetupComplete,
    caller: CallerToken,
    form: Form<SignOutForm>,
) -> Result<Flash<Redirect>, Flash<Redirect>> {
    csrf(cookies, &form.csrf_token)?;
    if reauth::others_hold_slots(pool.inner(), &user.0.id, caller.0.as_deref())
        .await
        .map_err(back)?
    {
        reauth::confirm(
            pool.inner(),
            rate_limiter,
            &user.0.id,
            Some(&form.reauth()),
            &Action::SignOutOthers,
        )
        .await
        .map_err(back)?;
    }
    let done = sign_out::others(pool.inner(), &user.0.id, caller.0.as_deref())
        .await
        .map_err(back)?;
    Ok(Flash::success(Redirect::to(DEVICES), done.summary()))
}

pub fn routes() -> Vec<Route> {
    routes![create_device, revoke_device, sign_out_others]
}
