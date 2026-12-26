//! Changing the E2EE password (e2ee.md §11.3).
//!
//! The client picks a new salt, runs the KDF, and sends the new login
//! verifier (client-login accounts) and a new password slot. One transaction
//! swaps them in, with a compare-and-swap on the salt and the password slot
//! the client last saw, so two changes can't interleave and leave a verifier
//! and a slot from different passwords.
//!
//! The strength rule (at least 10 characters, zxcvbn score 3) is checked by
//! the client (`irondrive_crypto::strength`); the server never sees the
//! password.

use irondrive_crypto::slots::{SlotKind, SlotRecord};
use serde::Deserialize;

use super::account::AccountRow;
use super::login::{auth_key_text, KDF_SALT_LEN};
use super::records::{self, SlotIn};
use super::{b64, changed_meanwhile, events, malformed, LOGIN_CLIENT};
use crate::db::DbPool;
use crate::errors::AppError;
use crate::services::auth_service;
use crate::services::sign_out::{self, SignedOut};

#[derive(Debug, Clone, Deserialize)]
pub struct Expected {
    /// The salt the client derived the current keys with.
    #[serde(with = "b64")]
    pub kdf_salt: Vec<u8>,
    /// The password slot it's replacing; `null` if there is none.
    #[serde(default)]
    pub password_slot_id: Option<String>,
}

#[derive(Debug, Clone, Deserialize)]
pub struct ChangeRequest {
    /// The current login password: the auth key for client-login accounts.
    pub password: String,
    #[serde(with = "b64")]
    pub kdf_salt: Vec<u8>,
    /// The new auth key (client-login accounts only).
    #[serde(default)]
    pub auth_key: Option<String>,
    /// The new password slot. Required if the account has one now.
    #[serde(default)]
    pub password_slot: Option<SlotIn>,
    pub expected: Expected,
    /// Sign out every other session and device in the same transaction.
    #[serde(default)]
    pub sign_out_others: bool,
}

pub(crate) fn check_salt(salt: &[u8]) -> Result<Vec<u8>, AppError> {
    if salt.len() != KDF_SALT_LEN {
        return Err(malformed("kdf_salt"));
    }
    Ok(salt.to_vec())
}

/// The new `users.password_hash`, if the change sets one: the auth key for
/// client-login accounts (required), a new login password for two-password
/// accounts (optional, only where the caller allows it).
pub(crate) async fn new_login_hash(
    account: &AccountRow,
    auth_key: Option<&str>,
    login_password: Option<&str>,
) -> Result<Option<String>, AppError> {
    if account.login == LOGIN_CLIENT {
        let text = auth_key.ok_or_else(|| malformed("auth_key"))?;
        if login_password.is_some() {
            return Err(malformed("new_login_password"));
        }
        let text = auth_key_text("auth_key", text)?;
        return Ok(Some(auth_service::hash_new_password(&text).await?));
    }
    if auth_key.is_some() {
        return Err(malformed("auth_key"));
    }
    match login_password {
        Some(p) => Ok(Some(auth_service::hash_new_password(p).await?)),
        None => Ok(None),
    }
}

/// A new password slot for the account's current ARK, signed by its current
/// bundle.
pub(crate) async fn check_password_slot(
    pool: &DbPool,
    account: &AccountRow,
    slot: &SlotIn,
) -> Result<(SlotRecord, Vec<u8>), AppError> {
    let bundle = records::bundle(pool, &account.user_id, account.key_version).await?;
    let record = slot.check(
        &records::user_id(&account.user_id)?,
        account.ark_version_u32()?,
        &bundle.signing_key()?,
    )?;
    if record.kind != SlotKind::Password {
        return Err(malformed("password_slot.kind"));
    }
    Ok((record, slot.signature.clone()))
}

/// Change the password. `keep` is the hash of the caller's token, kept when
/// signing out the others.
pub async fn change(
    pool: &DbPool,
    user_id: &str,
    keep: Option<&str>,
    req: &ChangeRequest,
) -> Result<SignedOut, AppError> {
    let account = super::account::find(pool, user_id)
        .await?
        .ok_or_else(super::not_set_up)?;
    auth_service::verify_user_password(pool, user_id, &req.password).await?;
    let salt = check_salt(&req.kdf_salt)?;
    if salt == account.kdf_salt {
        return Err(malformed("kdf_salt"));
    }
    let new_hash = new_login_hash(&account, req.auth_key.as_deref(), None).await?;
    let slot = match &req.password_slot {
        Some(s) => Some(check_password_slot(pool, &account, s).await?),
        None => None,
    };
    if slot.is_none() && (account.login != LOGIN_CLIENT || req.expected.password_slot_id.is_some())
    {
        // Turning the password slot off has its own rules (slots::remove).
        return Err(AppError::Validation(
            "Send the new password slot with the new password.".into(),
        ));
    }

    let mut tx = pool.begin().await?;
    let done = sqlx::query(sqlx::AssertSqlSafe(format!(
        "UPDATE e2ee_accounts SET kdf_salt = ?, updated_at = {}
         WHERE user_id = ? AND kdf_salt = ? AND ark_version = ?",
        super::NOW
    )))
    .bind(&salt)
    .bind(user_id)
    .bind(&req.expected.kdf_salt)
    .bind(account.ark_version)
    .execute(&mut *tx)
    .await?;
    if done.rows_affected() != 1 {
        return Err(changed_meanwhile());
    }
    match &req.expected.password_slot_id {
        Some(old) => {
            let gone = sqlx::query(
                "DELETE FROM e2ee_slots WHERE slot_id = ? AND user_id = ? AND kind = 2",
            )
            .bind(old)
            .bind(user_id)
            .execute(&mut *tx)
            .await?;
            if gone.rows_affected() != 1 {
                return Err(changed_meanwhile());
            }
        }
        None => {
            let existing: i64 = sqlx::query_scalar(
                "SELECT COUNT(*) FROM e2ee_slots WHERE user_id = ? AND kind = 2",
            )
            .bind(user_id)
            .fetch_one(&mut *tx)
            .await?;
            if existing != 0 {
                return Err(changed_meanwhile());
            }
        }
    }
    if let Some((record, signature)) = &slot {
        records::insert_slot(&mut tx, user_id, record, signature).await?;
    }
    if let Some(hash) = &new_hash {
        sqlx::query(
            "UPDATE users SET password_hash = ?, updated_at = datetime('now') WHERE id = ?",
        )
        .bind(hash)
        .bind(user_id)
        .execute(&mut *tx)
        .await?;
    }
    events::record(&mut tx, user_id, events::PASSWORD_CHANGED, None).await?;
    let signed_out = if req.sign_out_others {
        sign_out::others_in(&mut tx, user_id, keep).await?
    } else {
        SignedOut::default()
    };
    tx.commit().await?;
    tracing::info!(user_id, "E2EE password changed");
    Ok(signed_out)
}
