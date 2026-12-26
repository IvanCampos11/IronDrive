//! Turning on E2EE for an account, and reading its state (e2ee.md §4.1,
//! §4.2, §15.2, §18).
//!
//! Setup sends everything at once: the KDF salt (and, for client login, the
//! auth key), the first public bundle with `enc_private`, the password slot,
//! and a recovery key or the explicit "no recovery" choice. Setup can't
//! finish without one of those (§11), nor without a slot that opens the ARK.

use irondrive_crypto::slots::SlotKind;
use serde::{Deserialize, Serialize};

use super::devices::{self, DeviceIn, DeviceKeysOut, Signer, KIND_APP};
use super::login::{auth_key_text, Prelogin, KDF_V1};
use super::password::check_salt;
use super::records::{self, BundleIn, BundleOut, SlotIn, SlotRow};
use super::recovery::{self, RecoveryKeyIn, RecoveryKeyOut};
use super::{b64, events, malformed, recovery_path_required, slots, LOGIN_CLIENT, LOGIN_SERVER};
use crate::db::DbPool;
use crate::errors::AppError;
use crate::services::{auth_service, key_service};

#[derive(Debug, Clone, sqlx::FromRow)]
pub struct AccountRow {
    pub user_id: String,
    pub login: String,
    pub kdf_version: i64,
    pub kdf_salt: Vec<u8>,
    pub ark_version: i64,
    pub key_version: i64,
    pub no_recovery_at: Option<String>,
    pub recovery_needed: bool,
    pub created_at: String,
}

impl AccountRow {
    pub fn ark_version_u32(&self) -> Result<u32, AppError> {
        u32::try_from(self.ark_version)
            .map_err(|_| AppError::Internal("Stored ARK version out of range".into()))
    }
}

pub async fn find<'c, E>(db: E, user_id: &str) -> Result<Option<AccountRow>, AppError>
where
    E: sqlx::Executor<'c, Database = sqlx::Sqlite>,
{
    Ok(sqlx::query_as::<_, AccountRow>(
        "SELECT user_id, login, kdf_version, kdf_salt, ark_version, key_version, no_recovery_at,
                recovery_needed, created_at
         FROM e2ee_accounts WHERE user_id = ?",
    )
    .bind(user_id)
    .fetch_optional(db)
    .await?)
}

/// KDF version and salt.
#[derive(Debug, Clone, Deserialize)]
pub struct KdfIn {
    pub version: u8,
    #[serde(with = "b64")]
    pub salt: Vec<u8>,
}

#[derive(Clone, Deserialize)]
pub struct SetupRequest {
    /// The current login password, checked once more. For `login: "client"`
    /// it's the last time the server sees it.
    pub password: String,
    /// `client` (keep the login password; it goes through the KDF from now
    /// on) or `server` (a separate E2EE password).
    pub login: String,
    pub kdf: KdfIn,
    /// The auth key from the KDF (`client` only).
    #[serde(default)]
    pub auth_key: Option<String>,
    /// The first ARK is version 1.
    pub ark_version: u32,
    /// Key version 1.
    pub bundle: BundleIn,
    #[serde(with = "b64")]
    pub enc_private: Vec<u8>,
    #[serde(default)]
    pub password_slot: Option<SlotIn>,
    #[serde(default)]
    pub recovery_key: Option<RecoveryKeyIn>,
    /// "No recovery", confirmed by the user after the warning (§18).
    #[serde(default)]
    pub no_recovery: bool,
    /// The device making the request adds itself: its keys, certificate and
    /// slot (only with a device token).
    #[serde(default)]
    pub device: Option<DeviceIn>,
}

/// The account as its owner's clients see it.
#[derive(Debug, Clone, Serialize)]
pub struct AccountState {
    pub user_id: String,
    pub login: String,
    pub kdf: Prelogin,
    pub ark_version: i64,
    pub key_version: i64,
    pub bundles: Vec<BundleOut>,
    /// The current bundle's private seeds under the current ARK.
    #[serde(with = "b64")]
    pub enc_private: Vec<u8>,
    pub slots: Vec<SlotRow>,
    /// Devices with keys: their public keys and certificates.
    pub devices: Vec<DeviceKeysOut>,
    pub recovery_key: Option<RecoveryKeyOut>,
    pub no_recovery_at: Option<String>,
    /// A recovery path went away on its own; clients ask for a new one.
    pub recovery_needed: bool,
    pub has_recovery_path: bool,
    pub created_at: String,
}

pub async fn state(pool: &DbPool, user_id: &str) -> Result<AccountState, AppError> {
    let account = find(pool, user_id).await?.ok_or_else(super::not_set_up)?;
    let bundles = records::bundles(pool, user_id).await?;
    let current = bundles
        .iter()
        .find(|b| b.key_version == account.key_version)
        .ok_or_else(|| AppError::Internal("E2EE account without its bundle".into()))?;
    if current.ark_version != account.ark_version {
        return Err(AppError::Internal(
            "E2EE bundle wrapped under an older ARK".into(),
        ));
    }
    let enc_private = current.enc_private.clone();
    let has_recovery_path =
        slots::has_recovery_path(&mut *pool.acquire().await?, user_id, account.ark_version).await?;
    Ok(AccountState {
        user_id: user_id.to_string(),
        kdf: Prelogin {
            kdf_version: u8::try_from(account.kdf_version).unwrap_or(0),
            salt: account.kdf_salt.clone(),
        },
        ark_version: account.ark_version,
        key_version: account.key_version,
        bundles: bundles.iter().map(|b| b.public(user_id)).collect(),
        enc_private,
        slots: records::slots(pool, user_id).await?,
        devices: devices::list(pool, user_id).await?,
        recovery_key: recovery::status(pool, user_id).await?,
        no_recovery_at: account.no_recovery_at,
        recovery_needed: account.recovery_needed,
        has_recovery_path,
        created_at: account.created_at,
        login: account.login,
    })
}

/// Public bundles of any E2EE account (`GET /api/v1/users/<id>/keys`).
#[derive(Debug, Clone, Serialize)]
pub struct PublicKeysOut {
    pub user_id: String,
    pub key_version: i64,
    pub bundles: Vec<BundleOut>,
}

pub async fn public_keys(pool: &DbPool, user_id: &str) -> Result<PublicKeysOut, AppError> {
    let account = find(pool, user_id).await?.ok_or(AppError::NotFound)?;
    Ok(PublicKeysOut {
        user_id: user_id.to_string(),
        key_version: account.key_version,
        bundles: records::bundles(pool, user_id)
            .await?
            .iter()
            .map(|b| b.public(user_id))
            .collect(),
    })
}

/// Turn on E2EE. `current_device` is the device whose token made the
/// request, if any. Returns the new state.
pub async fn setup(
    pool: &DbPool,
    user_id: &str,
    current_device: Option<&str>,
    req: &SetupRequest,
) -> Result<AccountState, AppError> {
    if find(pool, user_id).await?.is_some() {
        return Err(AppError::Conflict(
            "End-to-end encryption is already on for this account.".into(),
        ));
    }
    auth_service::verify_user_password(pool, user_id, &req.password).await?;

    let login = req.login.as_str();
    let auth_text = match (login, req.auth_key.as_deref()) {
        (LOGIN_CLIENT, Some(key)) => Some(auth_key_text("auth_key", key)?),
        (LOGIN_SERVER, None) => None,
        (LOGIN_CLIENT, None) | (LOGIN_SERVER, Some(_)) => return Err(malformed("auth_key")),
        _ => return Err(malformed("login")),
    };
    if login == LOGIN_CLIENT {
        // The server won't see the login password again, so it can't keep
        // unlocking server-side keys that it wraps.
        if let Some(keys) = key_service::find_user_keys(pool, user_id).await? {
            if keys.unlocks_at_login() {
                return Err(AppError::Validation(
                    "Your files on this server are protected with your login password. Choose a separate password for end-to-end encryption, or switch your files to standard protection first.".into(),
                ));
            }
        }
    }
    if req.kdf.version != KDF_V1 {
        return Err(malformed("kdf.version"));
    }
    let salt = check_salt(&req.kdf.salt)?;
    if req.ark_version != 1 || req.bundle.key_version != 1 {
        return Err(malformed("ark_version"));
    }

    let uid = records::user_id(user_id)?;
    let bundle = req.bundle.check(&uid)?;
    let signer = bundle.keys.sig;
    let password_slot = match &req.password_slot {
        Some(s) => {
            let record = s.check(&uid, 1, &signer)?;
            if record.kind != SlotKind::Password {
                return Err(malformed("password_slot.kind"));
            }
            Some((record, s.signature.clone()))
        }
        None => None,
    };
    let recovery = match &req.recovery_key {
        Some(r) => Some(r.check(&uid, 1, &signer)?),
        None => None,
    };
    let device = match (&req.device, current_device) {
        (Some(d), Some(device_id)) => {
            let (name,): (String,) =
                sqlx::query_as("SELECT name FROM devices WHERE id = ? AND user_id = ?")
                    .bind(device_id)
                    .bind(user_id)
                    .fetch_one(pool)
                    .await?;
            let signer = Signer {
                user_id: uid,
                ark_version: 1,
                key: &signer,
                key_version: 1,
            };
            let kind = devices::valid_kind(&d.kind)?;
            let checked = devices::check_device(
                &signer,
                device_id,
                &name,
                kind,
                d.keys.check()?,
                &d.certificate,
                &d.slot,
            )?;
            Some((device_id, checked))
        }
        (Some(_), None) => return Err(malformed("device")),
        (None, _) => None,
    };
    // The desktop app counts once there's another way in (slots.rs).
    let app_path = password_slot.is_some() && matches!(&device, Some((_, d)) if d.kind == KIND_APP);
    let has_path = recovery.is_some() || app_path;
    if !has_path && !req.no_recovery {
        return Err(recovery_path_required());
    }
    if password_slot.is_none() && recovery.is_none() && device.is_none() {
        return Err(super::last_slot());
    }
    let auth_hash = match &auth_text {
        Some(text) => Some(auth_service::hash_new_password(text).await?),
        None => None,
    };

    let mut tx = pool.begin().await?;
    let created = sqlx::query(
        "INSERT INTO e2ee_accounts (user_id, login, kdf_version, kdf_salt, ark_version,
             key_version, no_recovery_at)
         VALUES (?, ?, ?, ?, 1, 1, CASE WHEN ? THEN strftime('%Y-%m-%dT%H:%M:%SZ', 'now') END)
         ON CONFLICT DO NOTHING",
    )
    .bind(user_id)
    .bind(login)
    .bind(i64::from(KDF_V1))
    .bind(&salt)
    .bind(!has_path)
    .execute(&mut *tx)
    .await?;
    if created.rows_affected() != 1 {
        return Err(AppError::Conflict(
            "End-to-end encryption is already on for this account.".into(),
        ));
    }
    records::insert_bundle(&mut tx, user_id, &req.bundle, 1, &req.enc_private).await?;
    if let Some((record, signature)) = &password_slot {
        records::insert_slot(&mut tx, user_id, record, signature).await?;
    }
    if let Some((device_id, checked)) = &device {
        devices::store_in(&mut tx, user_id, device_id, checked).await?;
    }
    match &recovery {
        Some(key) => {
            recovery::store_in(&mut tx, user_id, key).await?;
            events::record(&mut tx, user_id, events::RECOVERY_KEY_ADDED, None).await?;
        }
        None if !has_path => events::record(&mut tx, user_id, events::NO_RECOVERY, None).await?,
        None => {}
    }
    if let Some(hash) = &auth_hash {
        sqlx::query(
            "UPDATE users SET password_hash = ?, updated_at = datetime('now') WHERE id = ?",
        )
        .bind(hash)
        .bind(user_id)
        .execute(&mut *tx)
        .await?;
    }
    events::record(&mut tx, user_id, events::ENABLED, None).await?;
    tx.commit().await?;
    tracing::info!(user_id, login, "End-to-end encryption turned on");
    state(pool, user_id).await
}

#[derive(Clone, Deserialize)]
pub struct NoRecoveryRequest {
    pub password: String,
    /// The user ticked "I understand that if I lose my password and devices,
    /// nobody can open my files" (§18).
    pub confirmed: bool,
}

/// Record the "no recovery" choice.
pub async fn record_no_recovery(
    pool: &DbPool,
    user_id: &str,
    req: &NoRecoveryRequest,
) -> Result<(), AppError> {
    find(pool, user_id).await?.ok_or_else(super::not_set_up)?;
    auth_service::verify_user_password(pool, user_id, &req.password).await?;
    if !req.confirmed {
        return Err(AppError::Validation(
            "Confirm that nobody can open your files if you lose every way in.".into(),
        ));
    }
    let mut tx = pool.begin().await?;
    sqlx::query(sqlx::AssertSqlSafe(format!(
        "UPDATE e2ee_accounts SET no_recovery_at = {now}, recovery_needed = 0, updated_at = {now}
         WHERE user_id = ?",
        now = super::NOW
    )))
    .bind(user_id)
    .execute(&mut *tx)
    .await?;
    events::record(&mut tx, user_id, events::NO_RECOVERY, None).await?;
    tx.commit().await?;
    Ok(())
}
