//! Server settings: the ones that can be changed here, and the rest as the
//! environment set them. Keys and other secrets are never shown.

use rocket::form::Form;
use rocket::http::{CookieJar, Status};
use rocket::request::FlashMessage;
use rocket::response::{Flash, Redirect};
use rocket::{Route, State};
use rocket_dyn_templates::{context, Template};
use serde_json::{json, Value};

use super::require_admin;
use crate::config::AppConfig;
use crate::db::DbPool;
use crate::errors::AppError;
use crate::guards::csrf_guard::{ensure_csrf_token, validate_csrf};
use crate::guards::session_guard::SessionSetupComplete;
use crate::models::user::User;
use crate::routes::pages::format_bytes;
use crate::services::auth_service;
use crate::services::rate_limit::RateLimiter;
use crate::services::settings;

fn back() -> Redirect {
    Redirect::to("/admin/settings")
}

fn stale_form() -> Flash<Redirect> {
    Flash::error(back(), "Your session changed — please try again.")
}

fn hours(n: u64) -> String {
    format!("{n} hour{}", if n == 1 { "" } else { "s" })
}

fn on_off(on: bool) -> &'static str {
    if on {
        "On"
    } else {
        "Off"
    }
}

/// The settings that only the environment can change.
fn read_only(config: &AppConfig) -> Vec<Value> {
    let row =
        |name: &str, var: &str, value: String| json!({ "name": name, "var": var, "value": value });
    vec![
        row(
            "Sign-in lasts",
            "IRONDRIVE_SESSION_EXPIRY_HOURS",
            hours(config.session_expiry_hours),
        ),
        row(
            "Upload chunk size",
            "IRONDRIVE_CHUNK_SIZE",
            format_bytes(config.chunk_size_bytes),
        ),
        row(
            "Parallel chunks",
            "IRONDRIVE_MAX_PARALLEL_CHUNKS",
            config.max_parallel_chunks.to_string(),
        ),
        row(
            "Unfinished uploads kept",
            "IRONDRIVE_CHUNK_UPLOAD_EXPIRY_HOURS",
            hours(config.chunk_upload_expiry_hours),
        ),
        row(
            "Trash kept",
            "IRONDRIVE_TRASH_RETENTION_DAYS",
            match config.trash_retention_days {
                0 => "Until emptied".to_string(),
                1 => "1 day".to_string(),
                n => format!("{n} days"),
            },
        ),
        row(
            "Scheduled integrity scans",
            "IRONDRIVE_INTEGRITY_SCAN_ENABLED",
            on_off(config.integrity_scan_enabled).to_string(),
        ),
        row(
            "Time between scans",
            "IRONDRIVE_INTEGRITY_SCAN_INTERVAL_HOURS",
            hours(config.integrity_scan_interval_hours),
        ),
        row(
            "HTTPS-only cookies",
            "IRONDRIVE_SECURE_COOKIES",
            on_off(config.secure_cookies).to_string(),
        ),
        row("Data folder", "IRONDRIVE_DATA_DIR", config.data_dir.clone()),
        row("Database folder", "IRONDRIVE_DB_DIR", config.db_dir.clone()),
    ]
}

/// GET /admin/settings
#[get("/admin/settings")]
pub async fn settings_page(
    pool: &State<DbPool>,
    config: &State<AppConfig>,
    cookies: &CookieJar<'_>,
    user: SessionSetupComplete,
    flash: Option<FlashMessage<'_>>,
) -> Result<Template, Status> {
    require_admin(&user.0)?;
    let set = settings::overrides(pool.inner())
        .await
        .map_err(|_| Status::InternalServerError)?;
    let now = settings::effective(pool.inner(), config.inner())
        .await
        .map_err(|_| Status::InternalServerError)?;
    Ok(Template::render(
        "admin/settings",
        context! {
            user: &user.0.username,
            csrf_token: ensure_csrf_token(cookies),
            current_path: "admin",
            tab: "settings",
            registration_enabled: now.registration_enabled,
            registration_set: set.registration_enabled.is_some(),
            default_quota: settings::exact_size(now.default_quota_bytes),
            default_quota_set: set.default_quota_bytes.is_some(),
            max_upload: settings::exact_size(now.max_upload_bytes),
            max_upload_set: set.max_upload_bytes.is_some(),
            direct_limit: format_bytes(now.direct_upload_limit()),
            fixed: read_only(config.inner()),
            flash_kind: flash.as_ref().map(|f| f.kind().to_string()),
            flash_msg: flash.as_ref().map(|f| f.message().to_string()),
        },
    ))
}

/// Store a setting and log who changed it.
async fn save(
    pool: &DbPool,
    admin: &User,
    key: &str,
    old: String,
    new: String,
) -> Result<(), Status> {
    settings::write(pool, key, new.as_bytes())
        .await
        .map_err(|_| Status::InternalServerError)?;
    tracing::info!(
        admin_id = %admin.id,
        admin = %admin.username,
        setting = key,
        old = %old,
        new = %new,
        "Server setting changed"
    );
    Ok(())
}

#[derive(FromForm)]
pub struct SignupsForm {
    pub csrf_token: String,
    pub enabled: bool,
    pub password: Option<String>,
}

/// POST /admin/settings/signups — turning sign-ups on needs the admin's
/// password.
#[post("/admin/settings/signups", data = "<form>")]
pub async fn set_signups(
    pool: &State<DbPool>,
    config: &State<AppConfig>,
    rate_limiter: &State<RateLimiter>,
    cookies: &CookieJar<'_>,
    user: SessionSetupComplete,
    form: Form<SignupsForm>,
) -> Result<Flash<Redirect>, Status> {
    require_admin(&user.0)?;
    if validate_csrf(cookies, &form.csrf_token).is_err() {
        return Ok(stale_form());
    }
    let pool = pool.inner();
    let old = settings::effective(pool, config.inner())
        .await
        .map_err(|_| Status::InternalServerError)?
        .registration_enabled;
    if form.enabled && !old {
        if !rate_limiter.check(&format!("admin-confirm:{}", user.0.id), 10, 900) {
            return Ok(Flash::error(
                back(),
                "Too many attempts. Please wait 15 minutes.",
            ));
        }
        let password = form.password.as_deref().unwrap_or("");
        match auth_service::verify_user_password(pool, &user.0.id, password).await {
            Ok(()) => {}
            Err(AppError::BadPassphrase) => {
                return Ok(Flash::error(
                    back(),
                    "That isn't your password. Sign-ups are still closed.",
                ))
            }
            Err(_) => return Err(Status::InternalServerError),
        }
    }
    save(
        pool,
        &user.0,
        settings::REGISTRATION_ENABLED,
        old.to_string(),
        form.enabled.to_string(),
    )
    .await?;
    Ok(Flash::success(
        back(),
        if form.enabled {
            "Sign-ups are open."
        } else {
            "Sign-ups are closed."
        },
    ))
}

#[derive(FromForm)]
pub struct SizeForm {
    pub csrf_token: String,
    pub size: String,
}

const BAD_SIZE: &str = "Enter a size from 1 MB to 1024 TB, like 10 GB.";

/// POST /admin/settings/default-quota — the storage limit of new accounts.
#[post("/admin/settings/default-quota", data = "<form>")]
pub async fn set_default_quota(
    pool: &State<DbPool>,
    config: &State<AppConfig>,
    cookies: &CookieJar<'_>,
    user: SessionSetupComplete,
    form: Form<SizeForm>,
) -> Result<Flash<Redirect>, Status> {
    require_admin(&user.0)?;
    if validate_csrf(cookies, &form.csrf_token).is_err() {
        return Ok(stale_form());
    }
    let Some(bytes) = settings::valid_size(&form.size) else {
        return Ok(Flash::error(back(), BAD_SIZE));
    };
    let old = settings::effective(pool.inner(), config.inner())
        .await
        .map_err(|_| Status::InternalServerError)?
        .default_quota_bytes;
    save(
        pool.inner(),
        &user.0,
        settings::DEFAULT_QUOTA,
        old.to_string(),
        bytes.to_string(),
    )
    .await?;
    Ok(Flash::success(
        back(),
        format!("New accounts now get {}.", format_bytes(bytes)),
    ))
}

/// POST /admin/settings/max-upload — the largest file accepted.
#[post("/admin/settings/max-upload", data = "<form>")]
pub async fn set_max_upload(
    pool: &State<DbPool>,
    config: &State<AppConfig>,
    cookies: &CookieJar<'_>,
    user: SessionSetupComplete,
    form: Form<SizeForm>,
) -> Result<Flash<Redirect>, Status> {
    require_admin(&user.0)?;
    if validate_csrf(cookies, &form.csrf_token).is_err() {
        return Ok(stale_form());
    }
    let Some(bytes) = settings::valid_size(&form.size) else {
        return Ok(Flash::error(back(), BAD_SIZE));
    };
    let old = settings::effective(pool.inner(), config.inner())
        .await
        .map_err(|_| Status::InternalServerError)?
        .max_upload_bytes;
    save(
        pool.inner(),
        &user.0,
        settings::MAX_UPLOAD,
        old.to_string(),
        bytes.to_string(),
    )
    .await?;
    Ok(Flash::success(
        back(),
        format!("Uploads are now limited to {}.", format_bytes(bytes)),
    ))
}

pub fn routes() -> Vec<Route> {
    routes![
        settings_page,
        set_signups,
        set_default_quota,
        set_max_upload
    ]
}
