//! Browser pages and forms for recovery keys (see `services::recovery_keys`).
//! A new key is rendered straight into the response (never through a flash
//! cookie or a redirect) and marked `no-store`.

// Flash<Redirect> on both sides, as in the other page handlers.
#![allow(clippy::result_large_err)]

use rocket::form::Form;
use rocket::http::{CookieJar, Header};
use rocket::request::FlashMessage;
use rocket::response::{Flash, Redirect};
use rocket::{Route, State};
use rocket_dyn_templates::{context, Template};

use crate::db::DbPool;
use crate::errors::AppError;
use crate::guards::csrf_guard::{ensure_csrf_token, validate_csrf};
use crate::guards::space_guard::SessionSpaceAdmin;
use crate::guards::SessionSetupComplete;
use crate::services::rate_limit::{ClientIp, RateLimiter};
use crate::services::recovery_keys::{self, RecoveryKey};
use crate::services::unlock_state::UnlockState;

use super::encryption::{UNLOCK_ATTEMPTS, UNLOCK_WINDOW_SECS};
use super::recovery_keys::RECOVER_ATTEMPTS;

const SETTINGS: &str = "/settings#security";

/// A page that must not be cached (it shows a recovery key).
#[derive(Responder)]
pub struct NoStore {
    inner: Template,
    cache: Header<'static>,
}

fn key_page(
    cookies: &CookieJar<'_>,
    username: &str,
    current_path: &str,
    title: &str,
    back_url: &str,
    for_space: bool,
    key: RecoveryKey,
) -> NoStore {
    let shown = key.to_display();
    let groups: Vec<&str> = shown.split('-').collect();
    NoStore {
        inner: Template::render(
            "recovery/key",
            context! {
                user: username,
                csrf_token: ensure_csrf_token(cookies),
                current_path: current_path,
                title: title,
                back_url: back_url,
                for_space: for_space,
                groups: groups,
                created: chrono::Utc::now().format("%Y-%m-%d").to_string(),
            },
        ),
        cache: Header::new("Cache-Control", "no-store"),
    }
}

fn error_message(e: AppError) -> String {
    match e {
        AppError::BadPassphrase => "That password or recovery key isn't right.".into(),
        AppError::Locked => "Unlock first, then try again.".into(),
        e => e.client_message(),
    }
}

fn back(to: &str, e: AppError) -> Flash<Redirect> {
    Flash::error(Redirect::to(to.to_owned()), error_message(e))
}

fn csrf(cookies: &CookieJar<'_>, token: &str, to: &str) -> Result<(), Flash<Redirect>> {
    validate_csrf(cookies, token)
        .map_err(|_| back(to, AppError::Validation("Please try again.".into())))
}

fn limited(
    limiter: &RateLimiter,
    key: String,
    attempts: u32,
    to: &str,
) -> Result<(), Flash<Redirect>> {
    if limiter.check(&key, attempts, UNLOCK_WINDOW_SECS) {
        Ok(())
    } else {
        Err(back(to, AppError::RateLimited))
    }
}

#[derive(FromForm)]
pub struct PasswordForm {
    pub csrf_token: String,
    pub current_password: String,
}

#[derive(FromForm)]
pub struct CheckForm {
    pub csrf_token: String,
    pub recovery_key: String,
}

#[derive(FromForm)]
pub struct CsrfForm {
    pub csrf_token: String,
}

// ---------------------------------------------------------------------------
// Account
// ---------------------------------------------------------------------------

/// POST /settings/recovery-key — create or replace; shows the key once.
#[post("/settings/recovery-key", data = "<form>")]
pub async fn create_account(
    pool: &State<DbPool>,
    unlock_state: &State<UnlockState>,
    rate_limiter: &State<RateLimiter>,
    cookies: &CookieJar<'_>,
    user: SessionSetupComplete,
    form: Form<PasswordForm>,
) -> Result<NoStore, Flash<Redirect>> {
    csrf(cookies, &form.csrf_token, SETTINGS)?;
    limited(
        rate_limiter,
        format!("unlock:{}", user.0.id),
        UNLOCK_ATTEMPTS,
        SETTINGS,
    )?;
    let key = recovery_keys::create_for_user(
        pool.inner(),
        unlock_state.inner(),
        &user.0.id,
        &form.current_password,
    )
    .await
    .map_err(|e| back(SETTINGS, e))?;
    Ok(key_page(
        cookies,
        &user.0.username,
        "settings",
        &user.0.username,
        SETTINGS,
        false,
        key,
    ))
}

#[post("/settings/recovery-key/check", data = "<form>")]
pub async fn check_account(
    pool: &State<DbPool>,
    rate_limiter: &State<RateLimiter>,
    cookies: &CookieJar<'_>,
    user: SessionSetupComplete,
    form: Form<CheckForm>,
) -> Result<Flash<Redirect>, Flash<Redirect>> {
    csrf(cookies, &form.csrf_token, SETTINGS)?;
    limited(
        rate_limiter,
        format!("unlock:{}", user.0.id),
        UNLOCK_ATTEMPTS,
        SETTINGS,
    )?;
    recovery_keys::check_for_user(pool.inner(), &user.0.id, &form.recovery_key)
        .await
        .map_err(|e| back(SETTINGS, e))?;
    Ok(Flash::success(
        Redirect::to(SETTINGS),
        "That's your recovery key. Keep it somewhere safe.",
    ))
}

#[post("/settings/recovery-key/revoke", data = "<form>")]
pub async fn revoke_account(
    pool: &State<DbPool>,
    rate_limiter: &State<RateLimiter>,
    cookies: &CookieJar<'_>,
    user: SessionSetupComplete,
    form: Form<PasswordForm>,
) -> Result<Flash<Redirect>, Flash<Redirect>> {
    csrf(cookies, &form.csrf_token, SETTINGS)?;
    limited(
        rate_limiter,
        format!("unlock:{}", user.0.id),
        UNLOCK_ATTEMPTS,
        SETTINGS,
    )?;
    recovery_keys::revoke_for_user(pool.inner(), &user.0.id, &form.current_password)
        .await
        .map_err(|e| back(SETTINGS, e))?;
    Ok(Flash::success(
        Redirect::to(SETTINGS),
        "Recovery key removed. The old one no longer works.",
    ))
}

/// GET /recover — forgotten password with a recovery key. Works signed out.
#[get("/recover")]
pub async fn recover_page(cookies: &CookieJar<'_>, flash: Option<FlashMessage<'_>>) -> Template {
    Template::render(
        "auth/recover",
        context! {
            csrf_token: ensure_csrf_token(cookies),
            flash_kind: flash.as_ref().map(|f| f.kind().to_string()),
            flash_msg: flash.as_ref().map(|f| f.message().to_string()),
        },
    )
}

#[derive(FromForm)]
pub struct RecoverForm {
    pub csrf_token: String,
    pub username: String,
    pub recovery_key: String,
    pub new_password: String,
    pub new_password_confirm: String,
    pub new_encryption_password: Option<String>,
}

#[post("/recover", data = "<form>")]
pub async fn recover_submit(
    pool: &State<DbPool>,
    unlock_state: &State<UnlockState>,
    rate_limiter: &State<RateLimiter>,
    client_ip: ClientIp,
    cookies: &CookieJar<'_>,
    form: Form<RecoverForm>,
) -> Result<Flash<Redirect>, Flash<Redirect>> {
    const BACK: &str = "/recover";
    csrf(cookies, &form.csrf_token, BACK)?;
    limited(
        rate_limiter,
        format!("recover:{}", client_ip.0),
        RECOVER_ATTEMPTS,
        BACK,
    )?;
    if form.new_password != form.new_password_confirm {
        return Err(back(
            BACK,
            AppError::Validation("The new passwords don't match.".into()),
        ));
    }
    recovery_keys::recover_account(
        pool.inner(),
        unlock_state.inner(),
        &form.username,
        &form.recovery_key,
        &form.new_password,
        form.new_encryption_password
            .as_deref()
            .filter(|p| !p.is_empty()),
    )
    .await
    .map_err(|e| match e {
        AppError::BadPassphrase => Flash::error(
            Redirect::to(BACK),
            "That username and recovery key don't match.",
        ),
        e => back(BACK, e),
    })?;
    Ok(Flash::success(
        Redirect::to("/login"),
        "Password reset. Sign in with your new password.",
    ))
}

// ---------------------------------------------------------------------------
// Password-protected spaces
// ---------------------------------------------------------------------------

#[post("/spaces/<space_id>/settings/recovery-key", data = "<form>")]
pub async fn create_space(
    pool: &State<DbPool>,
    unlock_state: &State<UnlockState>,
    cookies: &CookieJar<'_>,
    admin: SessionSpaceAdmin,
    space_id: &str,
    form: Form<CsrfForm>,
) -> Result<NoStore, Flash<Redirect>> {
    let to = format!("/spaces/{space_id}/settings");
    csrf(cookies, &form.csrf_token, &to)?;
    let key = recovery_keys::create_for_space(
        pool.inner(),
        unlock_state.inner(),
        &admin.space.space,
        &admin.user.id,
    )
    .await
    .map_err(|e| back(&to, e))?;
    Ok(key_page(
        cookies,
        &admin.user.username,
        "spaces",
        &admin.space.space.name,
        &to,
        true,
        key,
    ))
}

#[post("/spaces/<space_id>/settings/recovery-key/revoke", data = "<form>")]
pub async fn revoke_space(
    pool: &State<DbPool>,
    cookies: &CookieJar<'_>,
    admin: SessionSpaceAdmin,
    space_id: &str,
    form: Form<CsrfForm>,
) -> Result<Flash<Redirect>, Flash<Redirect>> {
    let to = format!("/spaces/{space_id}/settings");
    csrf(cookies, &form.csrf_token, &to)?;
    recovery_keys::revoke_for_space(pool.inner(), &admin.space.space.id, &admin.user.id)
        .await
        .map_err(|e| back(&to, e))?;
    Ok(Flash::success(
        Redirect::to(to),
        "Recovery key removed. The old one no longer works.",
    ))
}

#[derive(FromForm)]
pub struct RecoverSpaceForm {
    pub csrf_token: String,
    pub recovery_key: String,
    pub new_password: String,
    pub new_password_confirm: String,
}

#[post("/spaces/<space_id>/recover", data = "<form>")]
#[allow(clippy::too_many_arguments)]
pub async fn recover_space(
    pool: &State<DbPool>,
    unlock_state: &State<UnlockState>,
    rate_limiter: &State<RateLimiter>,
    cookies: &CookieJar<'_>,
    admin: SessionSpaceAdmin,
    space_id: &str,
    form: Form<RecoverSpaceForm>,
) -> Result<Flash<Redirect>, Flash<Redirect>> {
    let to = format!("/spaces/{space_id}");
    csrf(cookies, &form.csrf_token, &to)?;
    limited(
        rate_limiter,
        format!("space-unlock:{}:{}", admin.space.space.id, admin.user.id),
        UNLOCK_ATTEMPTS,
        &to,
    )?;
    if form.new_password != form.new_password_confirm {
        return Err(back(
            &to,
            AppError::Validation("The new passwords don't match.".into()),
        ));
    }
    recovery_keys::recover_space(
        pool.inner(),
        unlock_state.inner(),
        &admin.space.space,
        &admin.user.id,
        &form.recovery_key,
        &form.new_password,
    )
    .await
    .map_err(|e| back(&to, e))?;
    Ok(Flash::success(
        Redirect::to(to),
        "New space password set. Members need it to open the space.",
    ))
}

pub fn routes() -> Vec<Route> {
    routes![
        create_account,
        check_account,
        revoke_account,
        recover_page,
        recover_submit,
        create_space,
        revoke_space,
        recover_space,
    ]
}
