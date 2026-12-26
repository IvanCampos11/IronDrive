//! The account's security log (e2ee.md §11.2, §11.4): every new device,
//! recovery and change to how the account opens is recorded, and every
//! device of the account shows the list. Rows go in the same transaction as
//! the change they describe.

use serde::Serialize;
use sqlx::SqliteConnection;
use uuid::Uuid;

use crate::db::DbPool;
use crate::errors::AppError;

pub const ENABLED: &str = "e2ee_enabled";
pub const PASSWORD_CHANGED: &str = "password_changed";
pub const PASSWORD_SLOT_ON: &str = "password_slot_on";
pub const PASSWORD_SLOT_OFF: &str = "password_slot_off";
pub const RECOVERY_KEY_ADDED: &str = "recovery_key_added";
pub const RECOVERY_KEY_REMOVED: &str = "recovery_key_removed";
pub const NO_RECOVERY: &str = "no_recovery";
pub const RECOVERED: &str = "recovered_with_recovery_key";
pub const DEVICE_ADDED: &str = "device_added";
pub const DEVICE_REMOVED: &str = "device_removed";
pub const ACCOUNT_SECURED: &str = "account_secured";

#[derive(Debug, Clone, Serialize, sqlx::FromRow)]
pub struct SecurityEvent {
    pub id: String,
    pub kind: String,
    /// The device it's about (a new or removed device), if any.
    pub device_id: Option<String>,
    pub created_at: String,
}

pub async fn record(
    conn: &mut SqliteConnection,
    user_id: &str,
    kind: &str,
    device_id: Option<&str>,
) -> Result<(), AppError> {
    sqlx::query(
        "INSERT INTO e2ee_security_events (id, user_id, kind, device_id) VALUES (?, ?, ?, ?)",
    )
    .bind(Uuid::new_v4().to_string())
    .bind(user_id)
    .bind(kind)
    .bind(device_id)
    .execute(&mut *conn)
    .await?;
    Ok(())
}

/// Newest first, at most 200.
pub async fn list(pool: &DbPool, user_id: &str) -> Result<Vec<SecurityEvent>, AppError> {
    Ok(sqlx::query_as::<_, SecurityEvent>(
        "SELECT id, kind, device_id, created_at FROM e2ee_security_events
         WHERE user_id = ? ORDER BY created_at DESC, rowid DESC LIMIT 200",
    )
    .bind(user_id)
    .fetch_all(pool)
    .await?)
}
