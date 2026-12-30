//! Recent refused sign-ins, for the admin overview.
//!
//! Only the time, the client address and, when it names an account that
//! exists, the username. Anything else typed into the username field is
//! dropped, since it is sometimes a password. Old rows are pruned as new
//! ones arrive.

use serde::Serialize;

use crate::db::DbPool;
use crate::errors::AppError;

const KEEP_ROWS: i64 = 500;
const KEEP_DAYS: i64 = 30;

#[derive(Debug, Clone, Serialize, sqlx::FromRow)]
pub struct FailedLogin {
    pub at: String,
    pub username: Option<String>,
    pub ip: String,
}

/// Whether a sign-in failed because of what was typed, as opposed to a
/// server error.
fn refused(error: &AppError) -> bool {
    matches!(error, AppError::Unauthorized)
        || error.client_message() == crate::services::e2ee::client_required().client_message()
}

/// Record a sign-in that failed with `error`, if it was refused. Best effort.
pub async fn note(pool: &DbPool, error: &AppError, username: &str, ip: &str) {
    if !refused(error) {
        return;
    }
    if let Err(e) = insert(pool, username.trim(), ip).await {
        tracing::warn!(error = %e, "Couldn't record a failed sign-in");
    }
}

async fn insert(pool: &DbPool, username: &str, ip: &str) -> Result<(), AppError> {
    sqlx::query(
        "INSERT INTO failed_logins (username, ip)
         VALUES ((SELECT username FROM users WHERE username = ? COLLATE NOCASE), ?)",
    )
    .bind(username)
    .bind(ip)
    .execute(pool)
    .await?;
    sqlx::query(
        "DELETE FROM failed_logins
         WHERE id <= (SELECT MAX(id) FROM failed_logins) - ?
            OR at < strftime('%Y-%m-%dT%H:%M:%SZ', 'now', '-' || ? || ' days')",
    )
    .bind(KEEP_ROWS)
    .bind(KEEP_DAYS)
    .execute(pool)
    .await?;
    Ok(())
}

/// The newest `limit` refused sign-ins.
pub async fn recent(pool: &DbPool, limit: i64) -> Result<Vec<FailedLogin>, AppError> {
    Ok(
        sqlx::query_as("SELECT at, username, ip FROM failed_logins ORDER BY id DESC LIMIT ?")
            .bind(limit)
            .fetch_all(pool)
            .await?,
    )
}

/// How many were refused in the last 24 hours (of those still kept).
pub async fn count_last_day(pool: &DbPool) -> Result<i64, AppError> {
    Ok(sqlx::query_scalar(
        "SELECT COUNT(*) FROM failed_logins
         WHERE at > strftime('%Y-%m-%dT%H:%M:%SZ', 'now', '-1 day')",
    )
    .fetch_one(pool)
    .await?)
}
