//! Per-device API tokens (#100).
//!
//! A device has one long-lived bearer token. Tokens start with
//! [`TOKEN_PREFIX`] so the auth guard knows where to look them up (and so
//! they are easy to recognise); only their SHA-256 is stored. They are made
//! by signing in from an app (`POST /api/v1/auth/login` with `device_name`)
//! or from a signed-in session (Settings, `POST /api/v1/devices`), never
//! from another device token, so a leaked token can't mint replacements
//! that outlive its revocation.
//!
//! Revoking deletes the device and keeps the token's hash for a while, so
//! the app gets `401 token_revoked` and can tell its user why.

use serde::Serialize;
use uuid::Uuid;

use crate::db::DbPool;
use crate::errors::AppError;
use crate::guards::auth_guard::hash_token;
use crate::services::auth_service;

pub const TOKEN_PREFIX: &str = "idv1_";
pub const STATE_ACTIVE: &str = "active";
/// Signed in, waiting for approval from another device (e2ee.md §11.2).
pub const STATE_PENDING: &str = "pending";
pub const VIA_LOGIN: &str = "login";
pub const VIA_SETTINGS: &str = "settings";

/// A device that was used this recently keeps a password-protected account
/// unlocked, like a session that hasn't expired (the default session
/// lifetime).
pub const UNLOCKED_WHILE_USED_WITHIN_HOURS: i64 = 168;

/// Revoked token hashes are kept this long for `token_revoked`.
pub const REVOKED_KEPT_DAYS: i64 = 90;

const MAX_NAME_CHARS: usize = 100;

/// `last_used_at` is written at most this often per device.
const LAST_USED_EVERY_MINUTES: i64 = 5;

#[derive(Debug, Clone, Serialize, sqlx::FromRow)]
pub struct Device {
    pub id: String,
    pub name: String,
    pub state: String,
    pub created_via: String,
    pub created_at: String,
    pub last_used_at: Option<String>,
}

/// A device as the API shows it to its owner.
#[derive(Debug, Serialize)]
pub struct DeviceView {
    #[serde(flatten)]
    pub device: Device,
    /// The request was made with this device's token.
    pub current: bool,
}

impl Device {
    pub fn view(self, current_device: Option<&str>) -> DeviceView {
        let current = current_device == Some(self.id.as_str());
        DeviceView {
            device: self,
            current,
        }
    }
}

/// What a device token stands for.
#[derive(Debug, PartialEq, Eq)]
pub enum TokenCheck {
    Active {
        device_id: String,
        user_id: String,
    },
    /// Revoked (or the password was reset): sign in again.
    Revoked,
    Unknown,
}

pub fn is_device_token(token: &str) -> bool {
    token.starts_with(TOKEN_PREFIX)
}

fn new_token() -> String {
    format!("{TOKEN_PREFIX}{}", auth_service::generate_session_token())
}

/// Trimmed name, 1 to 100 characters, no control characters.
pub fn valid_name(name: &str) -> Result<String, AppError> {
    let name = name.trim();
    if name.is_empty()
        || name.chars().count() > MAX_NAME_CHARS
        || name.chars().any(char::is_control)
    {
        return Err(AppError::Validation(
            "Device name must be 1 to 100 characters.".into(),
        ));
    }
    Ok(name.to_string())
}

const COLUMNS: &str = "id, name, state, created_via, created_at, last_used_at";

/// Times are RFC 3339 in UTC, which also sort as text.
const RFC3339: &str = "%Y-%m-%dT%H:%M:%SZ";
const NOW: &str = "strftime('%Y-%m-%dT%H:%M:%SZ', 'now')";

/// Make a device for `user_id`. Returns it with its token, which is shown
/// once and never stored.
pub async fn create(
    pool: &DbPool,
    user_id: &str,
    name: &str,
    via: &str,
) -> Result<(Device, String), AppError> {
    create_in_state(pool, user_id, name, via, STATE_ACTIVE).await
}

/// [`create`] in a given state: [`STATE_PENDING`] for a new device of an
/// E2EE account that another device will approve.
pub async fn create_in_state(
    pool: &DbPool,
    user_id: &str,
    name: &str,
    via: &str,
    state: &str,
) -> Result<(Device, String), AppError> {
    let name = valid_name(name)?;
    let token = new_token();
    let device = sqlx::query_as::<_, Device>(sqlx::AssertSqlSafe(format!(
        "INSERT INTO devices (id, user_id, name, token_hash, state, created_via, last_used_at)
         VALUES (?, ?, ?, ?, ?, ?, {NOW})
         RETURNING {COLUMNS}"
    )))
    .bind(Uuid::new_v4().to_string())
    .bind(user_id)
    .bind(&name)
    .bind(hash_token(&token))
    .bind(state)
    .bind(via)
    .fetch_one(pool)
    .await?;
    tracing::info!(user_id, device_id = %device.id, via, "Device token created");
    Ok((device, token))
}

/// The user's devices, most recently used first.
pub async fn list(pool: &DbPool, user_id: &str) -> Result<Vec<Device>, AppError> {
    Ok(sqlx::query_as::<_, Device>(sqlx::AssertSqlSafe(format!(
        "SELECT {COLUMNS} FROM devices WHERE user_id = ?
         ORDER BY COALESCE(last_used_at, created_at) DESC, created_at DESC"
    )))
    .bind(user_id)
    .fetch_all(pool)
    .await?)
}

pub async fn rename(
    pool: &DbPool,
    user_id: &str,
    device_id: &str,
    name: &str,
) -> Result<Device, AppError> {
    let name = valid_name(name)?;
    sqlx::query_as::<_, Device>(sqlx::AssertSqlSafe(format!(
        "UPDATE devices SET name = ? WHERE id = ? AND user_id = ? RETURNING {COLUMNS}"
    )))
    .bind(&name)
    .bind(device_id)
    .bind(user_id)
    .fetch_optional(pool)
    .await?
    .ok_or(AppError::NotFound)
}

/// Revoke one of the user's devices. `NotFound` if it isn't theirs.
pub async fn revoke(pool: &DbPool, user_id: &str, device_id: &str) -> Result<(), AppError> {
    let mut tx = pool.begin().await?;
    if !revoke_in(&mut tx, user_id, device_id).await? {
        return Err(AppError::NotFound);
    }
    tx.commit().await?;
    tracing::info!(user_id, device_id, "Device token revoked");
    Ok(())
}

/// [`revoke`] on an open transaction. An E2EE device's keys and slot go
/// with it (e2ee.md §7.5). `false` if the device isn't the user's.
pub async fn revoke_in(
    conn: &mut sqlx::SqliteConnection,
    user_id: &str,
    device_id: &str,
) -> Result<bool, AppError> {
    crate::services::e2ee::devices::forget_in(conn, user_id, &[device_id.to_string()]).await?;
    sqlx::query(
        "INSERT OR IGNORE INTO revoked_device_tokens (token_hash, user_id)
         SELECT token_hash, user_id FROM devices WHERE id = ? AND user_id = ?",
    )
    .bind(device_id)
    .bind(user_id)
    .execute(&mut *conn)
    .await?;
    let deleted = sqlx::query("DELETE FROM devices WHERE id = ? AND user_id = ?")
        .bind(device_id)
        .bind(user_id)
        .execute(&mut *conn)
        .await?;
    Ok(deleted.rows_affected() == 1)
}

/// Revoke every device of `user_id` inside a transaction that also drops
/// their sessions (password reset, recovery).
pub async fn revoke_all_in(
    conn: &mut sqlx::SqliteConnection,
    user_id: &str,
) -> Result<u64, AppError> {
    crate::services::e2ee::devices::forget_all_in(conn, user_id, None).await?;
    sqlx::query(
        "INSERT OR IGNORE INTO revoked_device_tokens (token_hash, user_id)
         SELECT token_hash, user_id FROM devices WHERE user_id = ?",
    )
    .bind(user_id)
    .execute(&mut *conn)
    .await?;
    let done = sqlx::query("DELETE FROM devices WHERE user_id = ?")
        .bind(user_id)
        .execute(&mut *conn)
        .await?;
    Ok(done.rows_affected())
}

/// Look up a device token by its hash, noting when it was last used.
pub async fn check(pool: &DbPool, token_hash: &str) -> Result<TokenCheck, AppError> {
    let row: Option<(String, String, String)> =
        sqlx::query_as("SELECT id, user_id, state FROM devices WHERE token_hash = ?")
            .bind(token_hash)
            .fetch_optional(pool)
            .await?;
    match row {
        Some((device_id, user_id, state)) if state == STATE_ACTIVE => {
            touch(pool, &device_id).await;
            Ok(TokenCheck::Active { device_id, user_id })
        }
        // Waiting for approval (E2EE pairing): good for nothing else.
        Some(_) => Ok(TokenCheck::Unknown),
        None => {
            let revoked: Option<i64> =
                sqlx::query_scalar("SELECT 1 FROM revoked_device_tokens WHERE token_hash = ?")
                    .bind(token_hash)
                    .fetch_optional(pool)
                    .await?;
            Ok(match revoked {
                Some(_) => TokenCheck::Revoked,
                None => TokenCheck::Unknown,
            })
        }
    }
}

/// Update `last_used_at`, at most every few minutes. Best effort.
async fn touch(pool: &DbPool, device_id: &str) {
    let result = sqlx::query(sqlx::AssertSqlSafe(format!(
        "UPDATE devices SET last_used_at = {NOW}
         WHERE id = ? AND (last_used_at IS NULL
             OR last_used_at < strftime('{RFC3339}', 'now', '-{LAST_USED_EVERY_MINUTES} minutes'))"
    )))
    .bind(device_id)
    .execute(pool)
    .await;
    if let Err(e) = result {
        tracing::warn!(device_id, error = %e, "Could not record device use");
    }
}

/// Whether one of the user's devices was used recently enough to keep their
/// keys unlocked (see [`UNLOCKED_WHILE_USED_WITHIN_HOURS`]).
pub async fn recently_used(pool: &DbPool, user_id: &str) -> Result<bool, AppError> {
    let found: Option<i64> = sqlx::query_scalar(sqlx::AssertSqlSafe(format!(
        "SELECT 1 FROM devices WHERE user_id = ? AND state = 'active'
         AND last_used_at > strftime('{RFC3339}', 'now', '-{UNLOCKED_WHILE_USED_WITHIN_HOURS} hours')
         LIMIT 1"
    )))
    .bind(user_id)
    .fetch_optional(pool)
    .await?;
    Ok(found.is_some())
}

/// Forget revoked token hashes older than [`REVOKED_KEPT_DAYS`].
pub async fn prune_revoked(pool: &DbPool) -> Result<u64, AppError> {
    let done = sqlx::query(sqlx::AssertSqlSafe(format!(
        "DELETE FROM revoked_device_tokens
         WHERE revoked_at < strftime('{RFC3339}', 'now', '-{REVOKED_KEPT_DAYS} days')"
    )))
    .execute(pool)
    .await?;
    Ok(done.rows_affected())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn tokens_are_prefixed_and_pass_the_format_check() {
        let t = new_token();
        assert!(is_device_token(&t));
        assert!(crate::guards::auth_guard::is_valid_token_format(&t));
        assert_ne!(t, new_token());
    }

    #[test]
    fn names() {
        assert_eq!(valid_name("  Laptop ").unwrap(), "Laptop");
        assert!(valid_name("").is_err());
        assert!(valid_name("   ").is_err());
        assert!(valid_name("a\nb").is_err());
        assert!(valid_name(&"x".repeat(101)).is_err());
        assert!(valid_name(&"é".repeat(100)).is_ok());
    }
}
