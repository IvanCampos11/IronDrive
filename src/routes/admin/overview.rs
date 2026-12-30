//! The server at a glance: storage, accounts and what's signed in to them,
//! refused sign-ins, background jobs, backups and the version.

use std::collections::HashMap;

use chrono::Utc;
use rocket::http::Status;
use rocket::{Route, State};
use rocket_dyn_templates::{context, Template};
use serde_json::{json, Value};

use super::require_admin;
use crate::backup::{self, BackupConfig};
use crate::config::AppConfig;
use crate::db::DbPool;
use crate::errors::AppError;
use crate::guards::session_guard::SessionSetupComplete;
use crate::models::user::User;
use crate::routes::pages::{format_bytes, usage_percent};
use crate::services::job_status::{self, JobRun};
use crate::services::{failed_logins, quota_service};

const FAILED_SHOWN: i64 = 20;

/// Free and total bytes of the volume holding `path`.
#[cfg(unix)]
fn volume_space(path: &str) -> Option<(u64, u64)> {
    let stat = rustix::fs::statvfs(path).ok()?;
    Some((
        stat.f_bavail.saturating_mul(stat.f_frsize),
        stat.f_blocks.saturating_mul(stat.f_frsize),
    ))
}

#[cfg(not(unix))]
fn volume_space(_path: &str) -> Option<(u64, u64)> {
    None
}

async fn counts_by_user(
    pool: &DbPool,
    sql: &'static str,
) -> Result<HashMap<String, i64>, AppError> {
    let rows: Vec<(String, i64)> = sqlx::query_as(sql).fetch_all(pool).await?;
    Ok(rows.into_iter().collect())
}

/// One background job's line. `every` is its interval in seconds, or `None`
/// when it's switched off.
fn job_row(name: &str, run: Option<JobRun>, every: Option<u64>) -> Value {
    let state = match (&run, every) {
        (_, None) => "off",
        (None, _) => "waiting",
        (Some(r), _) if !r.ok => "failed",
        (Some(r), Some(secs)) if job_status::overdue(r, secs, Utc::now()) => "overdue",
        _ => "ok",
    };
    json!({
        "name": name,
        "state": state,
        "at": run.as_ref().map(|r| r.at.to_rfc3339()),
        "detail": run.map(|r| r.detail),
    })
}

async fn jobs(pool: &DbPool, config: &AppConfig, backups: &BackupConfig) -> Vec<Value> {
    let scan_every = config
        .integrity_scan_enabled
        .then(|| config.integrity_scan_interval_hours.saturating_mul(3600));
    let trash_every = (config.trash_retention_days > 0).then_some(3600);
    let listed = [
        ("Session cleanup", job_status::SESSION_CLEANUP, Some(300)),
        (
            "Expired upload cleanup",
            job_status::CHUNK_CLEANUP,
            Some(1800),
        ),
        ("Trash cleanup", job_status::TRASH_CLEANUP, trash_every),
        (
            "Change log cleanup",
            job_status::CHANGE_FEED_CLEANUP,
            Some(6 * 3600),
        ),
        (
            "Encrypted storage upkeep",
            job_status::E2EE_UPKEEP,
            Some(900),
        ),
        ("Integrity scan", job_status::INTEGRITY_SCAN, scan_every),
    ];
    let mut rows = Vec::with_capacity(listed.len() + 1);
    for (name, job, every) in listed {
        rows.push(job_row(name, job_status::last(pool, job).await, every));
    }
    // Backups record their own outcome.
    let backup_run = backup::last_status(pool).await.map(|b| JobRun {
        at: b.at,
        ok: b.ok && b.offsite.as_ref().is_none_or(|o| o.ok),
        detail: match b.offsite {
            Some(o) if !o.ok => format!("Off-site {}", o.detail),
            _ => b.detail,
        },
    });
    let backup_every =
        (backups.interval_hours > 0).then(|| backups.interval_hours.saturating_mul(3600));
    rows.push(job_row("Database backup", backup_run, backup_every));
    rows
}

async fn overview(
    pool: &DbPool,
    config: &AppConfig,
    backups: &BackupConfig,
    admin: &User,
) -> Result<Template, AppError> {
    let sessions = {
        let now = Utc::now().format("%Y-%m-%d %H:%M:%S").to_string();
        let rows: Vec<(String, i64)> = sqlx::query_as(
            "SELECT user_id, COUNT(*) FROM sessions WHERE expires_at > ? GROUP BY user_id",
        )
        .bind(now)
        .fetch_all(pool)
        .await?;
        rows.into_iter().collect::<HashMap<_, _>>()
    };
    let devices = counts_by_user(
        pool,
        "SELECT user_id, COUNT(*) FROM devices WHERE state = 'active' GROUP BY user_id",
    )
    .await?;

    let backups = &backup::settings::effective(pool, config, backups)
        .await
        .config;

    let users = User::list_all(pool).await?;
    let mut rows = Vec::with_capacity(users.len());
    let mut counted = 0u64;
    for u in &users {
        let used = quota_service::usage_for_user(pool, config, &u.id, None)
            .await
            .map(|usage| usage.total())
            .ok();
        counted += used.unwrap_or(0);
        rows.push(json!({
            "username": u.username,
            "is_active": u.is_active,
            "used": used.map(format_bytes),
            "quota": format_bytes(u.quota_bytes.max(0) as u64),
            "usage_pct": usage_percent(used.unwrap_or(0), u.quota_bytes),
            "sessions": sessions.get(&u.id).copied().unwrap_or(0),
            "devices": devices.get(&u.id).copied().unwrap_or(0),
        }));
    }

    let volume = volume_space(&config.data_dir).map(|(free, total)| {
        let used = total.saturating_sub(free);
        json!({
            "free": format_bytes(free),
            "used": format_bytes(used),
            "total": format_bytes(total),
            "pct": (used.saturating_mul(100)).checked_div(total).unwrap_or(0),
        })
    });
    let backup = backup::last_status(pool).await.map(|b| {
        json!({
            "at": b.at.to_rfc3339(),
            "ok": b.ok,
            "size": b.size_bytes.map(format_bytes),
        })
    });
    let scan = job_status::last(pool, job_status::INTEGRITY_SCAN)
        .await
        .map(|r| json!({ "at": r.at.to_rfc3339(), "ok": r.ok, "detail": r.detail }));

    Ok(Template::render(
        "admin/overview",
        context! {
            user: &admin.username,
            current_path: "admin",
            tab: "overview",
            version: env!("CARGO_PKG_VERSION"),
            volume: volume,
            counted: format_bytes(counted),
            user_count: users.len(),
            active_count: users.iter().filter(|u| u.is_active).count(),
            session_count: sessions.values().sum::<i64>(),
            device_count: devices.values().sum::<i64>(),
            users: rows,
            failed: failed_logins::recent(pool, FAILED_SHOWN).await?,
            failed_day: failed_logins::count_last_day(pool).await?,
            jobs: jobs(pool, config, backups).await,
            backup: backup,
            scan: scan,
        },
    ))
}

/// GET /admin/overview
#[get("/admin/overview")]
pub async fn overview_page(
    pool: &State<DbPool>,
    config: &State<AppConfig>,
    backups: &State<BackupConfig>,
    user: SessionSetupComplete,
) -> Result<Template, Status> {
    require_admin(&user.0)?;
    overview(pool.inner(), config.inner(), backups.inner(), &user.0)
        .await
        .map_err(|e| {
            tracing::error!(error = %e, "Couldn't build the admin overview");
            Status::InternalServerError
        })
}

pub fn routes() -> Vec<Route> {
    routes![overview_page]
}
