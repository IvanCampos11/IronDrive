//! Adding and removing slots (e2ee.md §4.1, §11.3).
//!
//! Rules, checked inside the transaction that makes the change:
//!
//! - The change was built for the account's current ARK version: every
//!   transaction that touches slots starts with [`lock_ark`], so a rotation
//!   (`rotate.rs`) can't land between the check and the write.
//! - An account always keeps at least one slot for its current ARK
//!   (storage-safety rule 5): `409 last_slot`.
//! - Removing the last recovery path on purpose needs a new one, or the
//!   "no recovery" choice, in the same request: `409 recovery_path_required`.
//! - The password slot can only be turned off with a device slot and a
//!   recovery path (or "no recovery") in place (§11.3).
//!
//! Recovery paths are the recovery key, and the desktop app (a device of
//! kind `app`) as long as the account has another slot besides it: losing
//! either one leaves the other. A remembered browser doesn't count (§11).
//! Trusted contacts and the organisation come with their slices.

use rocket::http::Status;
use serde::Deserialize;
use sqlx::SqliteConnection;

use super::account::{self, AccountRow};
use super::records::{self, SlotIn};
use super::recovery::{self, RecoveryKeyIn};
use super::{changed_meanwhile, coded, events, last_slot, malformed, recovery_path_required};
use crate::db::DbPool;
use crate::errors::AppError;
use crate::services::auth_service;

pub const KIND_DEVICE: i64 = 1;
pub const KIND_PASSWORD: i64 = 2;
pub const KIND_RECOVERY: i64 = 3;

/// Whether the account has a way back in besides the password (§11).
pub async fn has_recovery_path(
    conn: &mut SqliteConnection,
    user_id: &str,
    ark_version: i64,
) -> Result<bool, AppError> {
    let found: Option<i64> = sqlx::query_scalar(
        "SELECT 1 FROM e2ee_slots WHERE user_id = ? AND ark_version = ? AND kind = 3 LIMIT 1",
    )
    .bind(user_id)
    .bind(ark_version)
    .fetch_optional(&mut *conn)
    .await?;
    if found.is_some() {
        return Ok(true);
    }
    let apps: i64 = sqlx::query_scalar(
        "SELECT COUNT(*) FROM e2ee_slots s JOIN device_keys d ON d.device_id = s.recipient_id
         WHERE s.user_id = ? AND s.ark_version = ? AND s.kind = 1 AND d.kind = 'app'",
    )
    .bind(user_id)
    .bind(ark_version)
    .fetch_one(&mut *conn)
    .await?;
    Ok(apps >= 1 && count(conn, user_id, ark_version, None).await? >= 2)
}

/// The first statement of a transaction that changes slots: takes the
/// write lock and checks that the ARK is still at `ark_version` (the one the
/// change was checked against), or `409` (changed meanwhile).
pub async fn lock_ark(
    conn: &mut SqliteConnection,
    user_id: &str,
    ark_version: i64,
) -> Result<(), AppError> {
    let done = sqlx::query(sqlx::AssertSqlSafe(format!(
        "UPDATE e2ee_accounts SET updated_at = {} WHERE user_id = ? AND ark_version = ?",
        super::NOW
    )))
    .bind(user_id)
    .bind(ark_version)
    .execute(&mut *conn)
    .await?;
    if done.rows_affected() != 1 {
        return Err(changed_meanwhile());
    }
    Ok(())
}

/// Slots that open the current ARK.
pub async fn count(
    conn: &mut SqliteConnection,
    user_id: &str,
    ark_version: i64,
    kind: Option<i64>,
) -> Result<i64, AppError> {
    Ok(sqlx::query_scalar(
        "SELECT COUNT(*) FROM e2ee_slots WHERE user_id = ? AND ark_version = ?
         AND (? IS NULL OR kind = ?)",
    )
    .bind(user_id)
    .bind(ark_version)
    .bind(kind)
    .bind(kind)
    .fetch_one(&mut *conn)
    .await?)
}

/// After a change: the account still opens, and still has a recovery path
/// unless "no recovery" is recorded.
pub async fn check_rules(
    conn: &mut SqliteConnection,
    user_id: &str,
    ark_version: i64,
) -> Result<(), AppError> {
    if count(conn, user_id, ark_version, None).await? == 0 {
        return Err(last_slot());
    }
    let no_recovery: Option<Option<String>> =
        sqlx::query_scalar("SELECT no_recovery_at FROM e2ee_accounts WHERE user_id = ?")
            .bind(user_id)
            .fetch_optional(&mut *conn)
            .await?;
    if no_recovery.flatten().is_none() && !has_recovery_path(conn, user_id, ark_version).await? {
        return Err(recovery_path_required());
    }
    Ok(())
}

#[derive(Clone, Deserialize)]
pub struct AddRequest {
    /// The login password (auth key for client-login accounts).
    pub password: String,
    /// A password slot (turning it back on), or omitted for a recovery key.
    #[serde(default)]
    pub slot: Option<SlotIn>,
    /// A new recovery key, with its slot.
    #[serde(default)]
    pub recovery_key: Option<RecoveryKeyIn>,
    /// The recovery slot this one replaces (compare-and-swap).
    #[serde(default)]
    pub replaces: Option<String>,
}

/// Add a password slot or a recovery key.
pub async fn add(pool: &DbPool, user_id: &str, req: &AddRequest) -> Result<(), AppError> {
    let account = account::find(pool, user_id)
        .await?
        .ok_or_else(super::not_set_up)?;
    auth_service::verify_user_password(pool, user_id, &req.password).await?;
    match (&req.slot, &req.recovery_key) {
        (Some(slot), None) => add_password_slot(pool, &account, slot).await,
        (None, Some(key)) => add_recovery_key(pool, &account, key, req.replaces.as_deref()).await,
        _ => Err(malformed("slot")),
    }
}

async fn add_password_slot(
    pool: &DbPool,
    account: &AccountRow,
    slot: &SlotIn,
) -> Result<(), AppError> {
    let (record, signature) = super::password::check_password_slot(pool, account, slot).await?;
    let user_id = account.user_id.as_str();
    let mut tx = pool.begin().await?;
    lock_ark(&mut tx, user_id, account.ark_version).await?;
    // The unique index allows one password slot per ARK version.
    records::insert_slot(&mut tx, user_id, &record, &signature).await?;
    events::record(&mut tx, user_id, events::PASSWORD_SLOT_ON, None).await?;
    tx.commit().await?;
    Ok(())
}

pub(crate) async fn add_recovery_key(
    pool: &DbPool,
    account: &AccountRow,
    key: &RecoveryKeyIn,
    replaces: Option<&str>,
) -> Result<(), AppError> {
    let user_id = account.user_id.as_str();
    let bundle = records::bundle(pool, user_id, account.key_version).await?;
    let checked = key.check(
        &records::user_id(user_id)?,
        account.ark_version_u32()?,
        &bundle.signing_key()?,
    )?;
    let mut tx = pool.begin().await?;
    lock_ark(&mut tx, user_id, account.ark_version).await?;
    let removed = sqlx::query(
        "DELETE FROM e2ee_slots WHERE user_id = ? AND kind = 3 AND ark_version = ?
         AND slot_id = ?",
    )
    .bind(user_id)
    .bind(account.ark_version)
    .bind(replaces)
    .execute(&mut *tx)
    .await?
    .rows_affected();
    let current = count(&mut tx, user_id, account.ark_version, Some(KIND_RECOVERY)).await?;
    // `replaces` must name the current recovery slot, and leaving it out
    // means there is none.
    if (replaces.is_some() && removed != 1) || current != 0 {
        return Err(changed_meanwhile());
    }
    recovery::store_in(&mut tx, user_id, &checked).await?;
    events::record(&mut tx, user_id, events::RECOVERY_KEY_ADDED, None).await?;
    tx.commit().await?;
    tracing::info!(user_id, "E2EE recovery key added");
    Ok(())
}

#[derive(Clone, Default, Deserialize)]
pub struct RemoveRequest {
    pub password: String,
    /// Removing the last recovery path: record "no recovery" instead (the
    /// user confirmed the warning).
    #[serde(default)]
    pub no_recovery: bool,
}

/// Remove a password or recovery slot. Device slots go with their device.
pub async fn remove(
    pool: &DbPool,
    user_id: &str,
    slot_id: &str,
    req: &RemoveRequest,
) -> Result<(), AppError> {
    let account = account::find(pool, user_id)
        .await?
        .ok_or_else(super::not_set_up)?;
    auth_service::verify_user_password(pool, user_id, &req.password).await?;
    let slot = records::slot(pool, user_id, slot_id)
        .await?
        .ok_or(AppError::NotFound)?;

    let mut tx = pool.begin().await?;
    lock_ark(&mut tx, user_id, account.ark_version).await?;
    let event = match slot.kind {
        KIND_PASSWORD => {
            // §11.3: with the password slot off, files open only on devices
            // and through recovery, so both must be there.
            if count(&mut tx, user_id, account.ark_version, Some(KIND_DEVICE)).await? == 0 {
                return Err(coded(
                    Status::Conflict,
                    "device_required",
                    "Approve one of your devices first. Without the password, your files open only on your devices or with your recovery key.",
                ));
            }
            events::PASSWORD_SLOT_OFF
        }
        KIND_RECOVERY => {
            recovery::remove_in(&mut tx, user_id).await?;
            events::RECOVERY_KEY_REMOVED
        }
        _ => {
            return Err(AppError::Validation(
                "Remove the device in your device list instead.".into(),
            ))
        }
    };
    let gone = sqlx::query("DELETE FROM e2ee_slots WHERE slot_id = ? AND user_id = ?")
        .bind(slot_id)
        .bind(user_id)
        .execute(&mut *tx)
        .await?;
    if gone.rows_affected() != 1 {
        return Err(changed_meanwhile());
    }
    if req.no_recovery {
        sqlx::query(sqlx::AssertSqlSafe(format!(
            "UPDATE e2ee_accounts SET no_recovery_at = {now}, updated_at = {now} WHERE user_id = ?",
            now = super::NOW
        )))
        .bind(user_id)
        .execute(&mut *tx)
        .await?;
        events::record(&mut tx, user_id, events::NO_RECOVERY, None).await?;
    }
    check_rules(&mut tx, user_id, account.ark_version).await?;
    events::record(&mut tx, user_id, event, None).await?;
    tx.commit().await?;
    tracing::info!(user_id, slot_id, "E2EE slot removed");
    Ok(())
}
