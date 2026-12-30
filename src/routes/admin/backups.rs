//! Backup settings: the off-site bucket and the schedule. Changing them needs
//! the administrator's password. The secret access key is never sent back.

use rocket::form::Form;
use rocket::http::{CookieJar, Status};
use rocket::request::FlashMessage;
use rocket::response::{Flash, Redirect};
use rocket::{Route, State};
use rocket_dyn_templates::{context, Template};
use serde_json::json;

use super::require_admin;
use crate::backup::{self, probe, s3, settings, BackupConfig};
use crate::config::AppConfig;
use crate::db::DbPool;
use crate::errors::AppError;
use crate::guards::csrf_guard::{ensure_csrf_token, validate_csrf};
use crate::guards::session_guard::SessionSetupComplete;
use crate::models::user::User;
use crate::services::auth_service;
use crate::services::rate_limit::RateLimiter;

fn back() -> Redirect {
    Redirect::to("/admin/backups")
}

fn refused(message: impl Into<String>) -> Flash<Redirect> {
    Flash::error(back(), message.into())
}

fn stale_form() -> Flash<Redirect> {
    refused("Your session changed — please try again.")
}

/// GET /admin/backups
#[get("/admin/backups")]
pub async fn backup_settings_page(
    pool: &State<DbPool>,
    config: &State<AppConfig>,
    backups: &State<BackupConfig>,
    cookies: &CookieJar<'_>,
    user: SessionSetupComplete,
    flash: Option<FlashMessage<'_>>,
) -> Result<Template, Status> {
    require_admin(&user.0)?;
    let pool = pool.inner();
    let now = settings::effective(pool, config.inner(), backups.inner()).await;
    let saved = settings::saved_bucket(pool).await.ok().flatten();
    let has_saved = crate::services::settings::read(pool, settings::BUCKET_KEY)
        .await
        .map_err(|_| Status::InternalServerError)?
        .is_some();
    let schedule_saved = crate::services::settings::read(pool, settings::INTERVAL_KEY)
        .await
        .map_err(|_| Status::InternalServerError)?
        .is_some();

    // The form starts from what's saved, or else what's in use.
    let used = now.config.s3.as_ref();
    let form = match &saved {
        Some(s) => json!({
            "endpoint": s.endpoint.as_deref().unwrap_or(""),
            "region": s.region,
            "bucket": s.bucket,
            "prefix": s.prefix.as_deref().unwrap_or(""),
            "access_key_id": s.access_key_id,
        }),
        None => {
            let endpoint = used.and_then(|s| s.endpoint.as_ref()).map(|e| {
                let scheme = if e.https { "https" } else { "http" };
                format!("{scheme}://{}{}", e.host, e.base_path)
            });
            json!({
                "endpoint": endpoint.unwrap_or_default(),
                "region": used.map_or("", |s| s.region.as_str()),
                "bucket": used.map_or("", |s| s.bucket.as_str()),
                "prefix": used.and_then(|s| s.prefix.as_deref()).unwrap_or(""),
                "access_key_id": used.map_or("", |s| s.access_key_id.as_str()),
            })
        }
    };
    let last = backup::last_offsite(pool).await.map(|o| {
        json!({
            "at": o.at.to_rfc3339(),
            "ok": o.ok,
            "detail": o.detail,
            "archive": o.archive,
        })
    });

    Ok(Template::render(
        "admin/backups",
        context! {
            user: &user.0.username,
            csrf_token: ensure_csrf_token(cookies),
            current_path: "admin",
            tab: "backups",
            form: form,
            has_saved: has_saved,
            secret_saved: saved.is_some(),
            from_environment: now.source == settings::Source::Environment,
            destination: used.map(s3::S3Config::describe),
            problem: now.problem,
            passphrase: now.config.passphrase.is_some(),
            interval_hours: now.config.interval_hours,
            keep: now.config.keep,
            schedule_saved: schedule_saved,
            allow_http: backups.s3_allow_http,
            last_offsite: last,
            flash_kind: flash.as_ref().map(|f| f.kind().to_string()),
            flash_msg: flash.as_ref().map(|f| f.message().to_string()),
        },
    ))
}

/// `Some(refusal)` unless `password` is the administrator's.
async fn confirm(
    pool: &DbPool,
    rate_limiter: &RateLimiter,
    admin: &User,
    password: &str,
) -> Result<Option<Flash<Redirect>>, Status> {
    if !rate_limiter.check(&format!("admin-confirm:{}", admin.id), 10, 900) {
        return Ok(Some(refused("Too many attempts. Please wait 15 minutes.")));
    }
    match auth_service::verify_user_password(pool, &admin.id, password).await {
        Ok(()) => Ok(None),
        Err(AppError::BadPassphrase) => Ok(Some(refused(
            "That isn't your password. Nothing was changed.",
        ))),
        Err(_) => Err(Status::InternalServerError),
    }
}

fn changed(admin: &User, what: &str) {
    tracing::info!(
        admin_id = %admin.id,
        admin = %admin.username,
        change = what,
        "Backup settings changed"
    );
}

/// Try the bucket in `config` with an object of the test's own.
async fn test_bucket(config: &BackupConfig) -> Result<String, String> {
    let Some(bucket) = config.s3.clone() else {
        return Err("No bucket is configured.".into());
    };
    let dir = config.dir.clone();
    backup::create_private_dir(&dir)
        .await
        .map_err(|e| format!("Couldn't use the backup folder: {e}"))?;
    let place = bucket.describe();
    tokio::task::spawn_blocking(move || probe::check(&s3::Bucket::new(&bucket), &dir))
        .await
        .map_err(|e| e.to_string())??;
    Ok(place)
}

#[derive(FromForm)]
pub struct BucketForm {
    pub csrf_token: String,
    pub password: String,
    pub endpoint: String,
    pub region: String,
    pub bucket: String,
    pub prefix: String,
    pub access_key_id: String,
    pub secret_access_key: String,
}

/// POST /admin/backups/bucket — save the off-site bucket, then try it.
#[post("/admin/backups/bucket", data = "<form>")]
pub async fn save_bucket(
    pool: &State<DbPool>,
    config: &State<AppConfig>,
    backups: &State<BackupConfig>,
    rate_limiter: &State<RateLimiter>,
    cookies: &CookieJar<'_>,
    user: SessionSetupComplete,
    form: Form<BucketForm>,
) -> Result<Flash<Redirect>, Status> {
    require_admin(&user.0)?;
    if validate_csrf(cookies, &form.csrf_token).is_err() {
        return Ok(stale_form());
    }
    let pool = pool.inner();
    if let Some(no) = confirm(pool, rate_limiter, &user.0, &form.password).await? {
        return Ok(no);
    }
    let saved = settings::saved_bucket(pool).await.ok().flatten();
    let input = settings::BucketInput {
        endpoint: &form.endpoint,
        region: &form.region,
        bucket: &form.bucket,
        prefix: &form.prefix,
        access_key_id: &form.access_key_id,
        secret_access_key: &form.secret_access_key,
    };
    let bucket = match settings::prepare(
        config.inner(),
        backups.s3_allow_http,
        &input,
        saved.as_ref(),
    ) {
        Ok(bucket) => bucket,
        Err(message) => return Ok(refused(message)),
    };
    settings::save_bucket(pool, &bucket)
        .await
        .map_err(|_| Status::InternalServerError)?;
    changed(&user.0, "off-site bucket saved");

    let now = settings::effective(pool, config.inner(), backups.inner()).await;
    Ok(match test_bucket(&now.config).await {
        Ok(place) => Flash::success(back(), format!("Saved. Connected to {place}.")),
        Err(e) => refused(format!("Saved, but the connection test failed. {e}")),
    })
}

#[derive(FromForm)]
pub struct ConfirmForm {
    pub csrf_token: String,
    pub password: String,
}

/// POST /admin/backups/bucket/remove — return to the environment's bucket.
#[post("/admin/backups/bucket/remove", data = "<form>")]
pub async fn remove_bucket(
    pool: &State<DbPool>,
    backups: &State<BackupConfig>,
    rate_limiter: &State<RateLimiter>,
    cookies: &CookieJar<'_>,
    user: SessionSetupComplete,
    form: Form<ConfirmForm>,
) -> Result<Flash<Redirect>, Status> {
    require_admin(&user.0)?;
    if validate_csrf(cookies, &form.csrf_token).is_err() {
        return Ok(stale_form());
    }
    if let Some(no) = confirm(pool.inner(), rate_limiter, &user.0, &form.password).await? {
        return Ok(no);
    }
    settings::remove_bucket(pool.inner())
        .await
        .map_err(|_| Status::InternalServerError)?;
    changed(&user.0, "saved off-site bucket removed");
    Ok(Flash::success(
        back(),
        match &backups.s3 {
            Some(env) => format!("Removed. Using {} from the environment.", env.describe()),
            None => "Removed. Off-site copies are off.".to_string(),
        },
    ))
}

#[derive(FromForm)]
pub struct TestForm {
    pub csrf_token: String,
}

/// POST /admin/backups/test — try the bucket in use.
#[post("/admin/backups/test", data = "<form>")]
pub async fn test_connection(
    pool: &State<DbPool>,
    config: &State<AppConfig>,
    backups: &State<BackupConfig>,
    rate_limiter: &State<RateLimiter>,
    cookies: &CookieJar<'_>,
    user: SessionSetupComplete,
    form: Form<TestForm>,
) -> Result<Flash<Redirect>, Status> {
    require_admin(&user.0)?;
    if validate_csrf(cookies, &form.csrf_token).is_err() {
        return Ok(stale_form());
    }
    if !rate_limiter.check(&format!("backup-test:{}", user.0.id), 10, 300) {
        return Ok(refused("Too many tests. Please wait a few minutes."));
    }
    let now = settings::effective(pool.inner(), config.inner(), backups.inner()).await;
    if let Some(problem) = &now.problem {
        return Ok(refused(format!("Not tested: {problem}.")));
    }
    Ok(match test_bucket(&now.config).await {
        Ok(place) => Flash::success(back(), format!("Connected to {place}.")),
        Err(e) => refused(e),
    })
}

#[derive(FromForm)]
pub struct ScheduleForm {
    pub csrf_token: String,
    pub password: String,
    pub interval_hours: String,
    pub keep: String,
}

/// POST /admin/backups/schedule
#[post("/admin/backups/schedule", data = "<form>")]
pub async fn save_schedule(
    pool: &State<DbPool>,
    rate_limiter: &State<RateLimiter>,
    cookies: &CookieJar<'_>,
    user: SessionSetupComplete,
    form: Form<ScheduleForm>,
) -> Result<Flash<Redirect>, Status> {
    require_admin(&user.0)?;
    if validate_csrf(cookies, &form.csrf_token).is_err() {
        return Ok(stale_form());
    }
    let hours = form.interval_hours.trim().parse::<u64>().ok();
    let keep = form.keep.trim().parse::<usize>().ok();
    let (Some(hours), Some(keep)) = (
        hours.filter(|h| *h <= backup::MAX_INTERVAL_HOURS),
        keep.filter(|k| *k <= settings::MAX_KEEP),
    ) else {
        return Ok(refused(format!(
            "Enter whole numbers: up to {} hours, and up to {} backups.",
            backup::MAX_INTERVAL_HOURS,
            settings::MAX_KEEP
        )));
    };
    if let Some(no) = confirm(pool.inner(), rate_limiter, &user.0, &form.password).await? {
        return Ok(no);
    }
    settings::save_schedule(pool.inner(), hours, keep)
        .await
        .map_err(|_| Status::InternalServerError)?;
    changed(
        &user.0,
        &format!("schedule saved: every {hours} hours, keep {keep}"),
    );
    Ok(Flash::success(back(), "Schedule saved."))
}

/// POST /admin/backups/schedule/remove — return to the environment's.
#[post("/admin/backups/schedule/remove", data = "<form>")]
pub async fn remove_schedule(
    pool: &State<DbPool>,
    rate_limiter: &State<RateLimiter>,
    cookies: &CookieJar<'_>,
    user: SessionSetupComplete,
    form: Form<ConfirmForm>,
) -> Result<Flash<Redirect>, Status> {
    require_admin(&user.0)?;
    if validate_csrf(cookies, &form.csrf_token).is_err() {
        return Ok(stale_form());
    }
    if let Some(no) = confirm(pool.inner(), rate_limiter, &user.0, &form.password).await? {
        return Ok(no);
    }
    settings::remove_schedule(pool.inner())
        .await
        .map_err(|_| Status::InternalServerError)?;
    changed(&user.0, "saved schedule removed");
    Ok(Flash::success(
        back(),
        "Using the environment's schedule again.",
    ))
}

pub fn routes() -> Vec<Route> {
    routes![
        backup_settings_page,
        save_bucket,
        remove_bucket,
        test_connection,
        save_schedule,
        remove_schedule
    ]
}
