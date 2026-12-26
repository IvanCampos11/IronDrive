//! Optional recovery keys for accounts and password-protected spaces.
//!
//! Accounts on a password tier (`failsafe_user`, `pure_user`) and spaces in
//! `password` mode can only be opened with a password. A recovery key is an
//! extra, optional copy of the same key, wrapped under a random key the person
//! prints or writes down:
//!
//! - account: the X25519 private key (the one the password wraps);
//! - space: the space data key (the one the space password wraps).
//!
//! The recovery key is shown once and never stored. The server keeps only the
//! wrap (`recovery_keys`, see `key_crypto::wrap_with_recovery_key`), so it
//! can't open it alone: neither the master key nor the secret key is involved.
//!
//! Recovering sets a new password and rewraps the key under it in one
//! transaction that also checks the key it replaces is still the current one.
//! The recovery key stays valid afterwards until it is replaced or revoked.

pub mod format;

use serde::Serialize;
use uuid::Uuid;
use zeroize::Zeroizing;

use crate::db::DbPool;
use crate::errors::AppError;
use crate::models::space::Space;
use crate::models::user::User;
use crate::services::auth_service;
use crate::services::crypto_service::DataKey;
use crate::services::key_crypto::{self, UserSecret, KEY_LEN, RECOVERY_WRAP_V1};
use crate::services::key_service::{self, MODE_SINGLE, SPACE_PASSWORD};
use crate::services::unlock_state::UnlockState;

pub use format::RecoveryKey;

pub const OWNER_USER: &str = "user";
pub const OWNER_SPACE: &str = "space";

/// Whether a recovery key is set up, for settings pages and the API.
#[derive(Debug, Clone, Serialize, PartialEq, Eq)]
pub struct RecoveryKeyStatus {
    pub enabled: bool,
    pub created_at: Option<String>,
    /// Last time the key was checked or used to recover.
    pub last_used_at: Option<String>,
}

#[derive(sqlx::FromRow)]
struct Row {
    version: i64,
    salt: Vec<u8>,
    wrapped_key: Vec<u8>,
    created_at: String,
    last_used_at: Option<String>,
}

fn context(owner_type: &str, owner_id: &str) -> String {
    format!("{owner_type}:{owner_id}")
}

async fn find(pool: &DbPool, owner_type: &str, owner_id: &str) -> Result<Option<Row>, AppError> {
    Ok(sqlx::query_as::<_, Row>(
        "SELECT version, salt, wrapped_key, created_at, last_used_at
         FROM recovery_keys WHERE owner_type = ? AND owner_id = ?",
    )
    .bind(owner_type)
    .bind(owner_id)
    .fetch_optional(pool)
    .await?)
}

pub async fn status(
    pool: &DbPool,
    owner_type: &str,
    owner_id: &str,
) -> Result<RecoveryKeyStatus, AppError> {
    Ok(match find(pool, owner_type, owner_id).await? {
        Some(r) => RecoveryKeyStatus {
            enabled: true,
            created_at: Some(r.created_at),
            last_used_at: r.last_used_at,
        },
        None => RecoveryKeyStatus {
            enabled: false,
            created_at: None,
            last_used_at: None,
        },
    })
}

fn open_row(
    row: &Row,
    owner_type: &str,
    owner_id: &str,
    key: &RecoveryKey,
) -> Result<Zeroizing<[u8; KEY_LEN]>, AppError> {
    if row.version != RECOVERY_WRAP_V1 {
        return Err(AppError::Internal(format!(
            "Unknown recovery wrap version {}",
            row.version
        )));
    }
    key_crypto::unwrap_with_recovery_key(
        key.secret(),
        &row.salt,
        &context(owner_type, owner_id),
        &row.wrapped_key,
    )
}

/// Make a new recovery key for `key` and store its wrap, replacing any older
/// one. The wrap is opened again before it is stored. Returns the key to show.
async fn store_new(
    pool: &DbPool,
    owner_type: &str,
    owner_id: &str,
    key: &[u8; KEY_LEN],
    created_by: &str,
) -> Result<RecoveryKey, AppError> {
    let recovery = RecoveryKey::generate();
    let salt = key_crypto::new_recovery_salt();
    let ctx = context(owner_type, owner_id);
    let wrapped = key_crypto::wrap_with_recovery_key(recovery.secret(), &salt, &ctx, key)?;
    let check = key_crypto::unwrap_with_recovery_key(recovery.secret(), &salt, &ctx, &wrapped)?;
    if *check != *key {
        return Err(AppError::Internal(
            "Recovery wrap did not round-trip".into(),
        ));
    }
    sqlx::query(
        "INSERT INTO recovery_keys (owner_type, owner_id, version, salt, wrapped_key, created_by)
         VALUES (?, ?, ?, ?, ?, ?)
         ON CONFLICT (owner_type, owner_id) DO UPDATE SET
             version = excluded.version, salt = excluded.salt,
             wrapped_key = excluded.wrapped_key, created_by = excluded.created_by,
             created_at = datetime('now'), last_used_at = NULL",
    )
    .bind(owner_type)
    .bind(owner_id)
    .bind(RECOVERY_WRAP_V1)
    .bind(&salt)
    .bind(&wrapped)
    .bind(created_by)
    .execute(pool)
    .await?;
    Ok(recovery)
}

async fn remove(pool: &DbPool, owner_type: &str, owner_id: &str) -> Result<(), AppError> {
    let done = sqlx::query("DELETE FROM recovery_keys WHERE owner_type = ? AND owner_id = ?")
        .bind(owner_type)
        .bind(owner_id)
        .execute(pool)
        .await?;
    if done.rows_affected() == 0 {
        return Err(AppError::NotFound);
    }
    Ok(())
}

async fn mark_used(
    conn: &mut sqlx::SqliteConnection,
    owner_type: &str,
    owner_id: &str,
) -> Result<(), AppError> {
    sqlx::query(
        "UPDATE recovery_keys SET last_used_at = datetime('now')
         WHERE owner_type = ? AND owner_id = ?",
    )
    .bind(owner_type)
    .bind(owner_id)
    .execute(conn)
    .await?;
    Ok(())
}

// ---------------------------------------------------------------------------
// Accounts
// ---------------------------------------------------------------------------

/// Create (or replace) the recovery key of an unlocked account on a password
/// tier, after re-checking the login password.
pub async fn create_for_user(
    pool: &DbPool,
    unlock: &UnlockState,
    user_id: &str,
    login_password: &str,
) -> Result<RecoveryKey, AppError> {
    auth_service::verify_user_password(pool, user_id, login_password).await?;
    let keys = key_service::find_user_keys(pool, user_id)
        .await?
        .ok_or(AppError::NotFound)?;
    if keys.is_server() {
        return Err(AppError::Validation(
            "With standard protection the server can always open your files, so there's nothing to recover.".into(),
        ));
    }
    let secret = unlock.get_user_secret(user_id).ok_or(AppError::Locked)?;
    if secret.public_key().as_slice() != keys.public_key.as_slice() {
        return Err(AppError::Internal(
            "Unlocked key doesn't match the stored public key".into(),
        ));
    }
    let key = store_new(pool, OWNER_USER, user_id, secret.as_bytes(), user_id).await?;
    tracing::info!(user_id = %user_id, "Account recovery key created");
    Ok(key)
}

/// Remove an account's recovery key, after re-checking the login password.
pub async fn revoke_for_user(
    pool: &DbPool,
    user_id: &str,
    login_password: &str,
) -> Result<(), AppError> {
    auth_service::verify_user_password(pool, user_id, login_password).await?;
    remove(pool, OWNER_USER, user_id).await?;
    tracing::info!(user_id = %user_id, "Account recovery key revoked");
    Ok(())
}

/// Open the account's private key with a recovery key and check it is the
/// account's current key.
async fn open_user_key(
    pool: &DbPool,
    user_id: &str,
    public_key: &[u8],
    key_text: &str,
) -> Result<UserSecret, AppError> {
    let key = RecoveryKey::parse(key_text)?;
    let row = find(pool, OWNER_USER, user_id)
        .await?
        .ok_or(AppError::BadPassphrase)?;
    let raw = open_row(&row, OWNER_USER, user_id, &key)?;
    let secret = UserSecret::from_bytes(*raw);
    if secret.public_key().as_slice() != public_key {
        tracing::error!(user_id = %user_id, "Recovery key opens a key that isn't the account's");
        return Err(AppError::BadPassphrase);
    }
    Ok(secret)
}

/// Check that `key_text` is this account's recovery key (nothing changes
/// except the "last used" time).
pub async fn check_for_user(pool: &DbPool, user_id: &str, key_text: &str) -> Result<(), AppError> {
    let keys = key_service::find_user_keys(pool, user_id)
        .await?
        .ok_or(AppError::NotFound)?;
    open_user_key(pool, user_id, &keys.public_key, key_text).await?;
    mark_used(&mut *pool.acquire().await?, OWNER_USER, user_id).await
}

/// Forgotten password: set a new login password (and, for two-password
/// accounts, a new encryption password) and rewrap the account key under the
/// one that unlocks it. Works signed out. Every failure that could tell
/// whether the account or its recovery key exists is [`AppError::BadPassphrase`].
/// Signs the account out everywhere and records a security notice.
pub async fn recover_account(
    pool: &DbPool,
    unlock: &UnlockState,
    username: &str,
    key_text: &str,
    new_password: &str,
    new_encryption_password: Option<&str>,
) -> Result<(), AppError> {
    let user = User::find_by_username(pool, username.trim())
        .await?
        .filter(|u| u.is_active)
        .ok_or(AppError::BadPassphrase)?;
    let keys = key_service::find_user_keys(pool, &user.id)
        .await?
        .filter(|k| !k.is_server())
        .ok_or(AppError::BadPassphrase)?;
    let secret = open_user_key(pool, &user.id, &keys.public_key, key_text).await?;

    let new_hash = auth_service::hash_new_password(new_password).await?;
    let wrap_password = if keys.password_mode == MODE_SINGLE {
        new_password
    } else {
        let p = new_encryption_password
            .filter(|p| !p.is_empty())
            .ok_or_else(|| AppError::Validation("Choose a new encryption password too.".into()))?;
        key_service::validate_key_password(p)?;
        if p == new_password {
            return Err(AppError::Validation(
                "Your encryption password must be different from your login password.".into(),
            ));
        }
        p
    };
    let salt = key_crypto::new_salt();
    let wrapped = key_crypto::wrap_with_password(wrap_password, &salt, secret.as_bytes()).await?;
    let check = key_crypto::unwrap_with_password(wrap_password, &salt, &wrapped).await?;
    if *check != *secret.as_bytes() {
        return Err(AppError::Internal(
            "Password wrap did not round-trip".into(),
        ));
    }

    let mut tx = pool.begin().await?;
    // Only replace the wrap of the key we just recovered.
    let done = sqlx::query(
        "UPDATE user_keys SET wrapped_private_key = ?, kdf_salt = ?, updated_at = datetime('now')
         WHERE user_id = ? AND public_key = ? AND tier != 'server'",
    )
    .bind(&wrapped)
    .bind(&salt)
    .bind(&user.id)
    .bind(&keys.public_key)
    .execute(&mut *tx)
    .await?;
    if done.rows_affected() != 1 {
        return Err(AppError::Conflict(
            "The account's keys changed meanwhile. Try again.".into(),
        ));
    }
    sqlx::query("UPDATE users SET password_hash = ?, updated_at = datetime('now') WHERE id = ?")
        .bind(&new_hash)
        .bind(&user.id)
        .execute(&mut *tx)
        .await?;
    // A plain login password from now on (e2ee.md §11.6).
    crate::services::e2ee::login::to_server_login_in(&mut tx, &user.id).await?;
    mark_used(&mut tx, OWNER_USER, &user.id).await?;
    sqlx::query(
        "INSERT INTO recovery_audit_log (id, target_type, target_id, target_user_id, recovered_by)
         VALUES (?, 'recovery_key', ?, ?, ?)",
    )
    .bind(Uuid::new_v4().to_string())
    .bind(&user.id)
    .bind(&user.id)
    .bind(&user.id)
    .execute(&mut *tx)
    .await?;
    sqlx::query("DELETE FROM sessions WHERE user_id = ?")
        .bind(&user.id)
        .execute(&mut *tx)
        .await?;
    crate::services::devices::revoke_all_in(&mut tx, &user.id).await?;
    tx.commit().await?;

    key_service::lock_user(pool, unlock, &user.id).await?;
    tracing::warn!(user_id = %user.id, "Password reset with the account recovery key");
    Ok(())
}

// ---------------------------------------------------------------------------
// Password-protected spaces
// ---------------------------------------------------------------------------

fn require_password_space(space: &Space) -> Result<(), AppError> {
    if space.encryption_mode != SPACE_PASSWORD {
        return Err(AppError::Validation(
            "Only password-protected spaces use a recovery key.".into(),
        ));
    }
    Ok(())
}

/// Create (or replace) the recovery key of a password-protected space the
/// caller has unlocked. Admin-only (the route guard checks).
pub async fn create_for_space(
    pool: &DbPool,
    unlock: &UnlockState,
    space: &Space,
    actor_id: &str,
) -> Result<RecoveryKey, AppError> {
    require_password_space(space)?;
    if !unlock.has_unlocked_space(&space.id, actor_id) {
        return Err(AppError::Locked);
    }
    let data_key = unlock.get_space_key(&space.id).ok_or(AppError::Locked)?;
    let key = store_new(pool, OWNER_SPACE, &space.id, data_key.as_bytes(), actor_id).await?;
    tracing::info!(space_id = %space.id, user_id = %actor_id, "Space recovery key created");
    Ok(key)
}

pub async fn revoke_for_space(
    pool: &DbPool,
    space_id: &str,
    actor_id: &str,
) -> Result<(), AppError> {
    remove(pool, OWNER_SPACE, space_id).await?;
    tracing::info!(space_id = %space_id, user_id = %actor_id, "Space recovery key revoked");
    Ok(())
}

/// Forgotten space password: open the data key with the recovery key, set a
/// new space password and rewrap the key under it. Everyone else has to type
/// the new password; the caller is left with the space unlocked.
pub async fn recover_space(
    pool: &DbPool,
    unlock: &UnlockState,
    space: &Space,
    actor_id: &str,
    key_text: &str,
    new_password: &str,
) -> Result<(), AppError> {
    require_password_space(space)?;
    key_service::validate_key_password(new_password)?;
    let key = RecoveryKey::parse(key_text)?;
    let row = find(pool, OWNER_SPACE, &space.id)
        .await?
        .ok_or(AppError::RecoveryNotAvailable)?;
    let data_key = open_row(&row, OWNER_SPACE, &space.id, &key)?;

    let salt = key_crypto::new_salt();
    let wrapped = key_crypto::wrap_with_password(new_password, &salt, &data_key).await?;
    let check = key_crypto::unwrap_with_password(new_password, &salt, &wrapped).await?;
    if *check != *data_key {
        return Err(AppError::Internal(
            "Password wrap did not round-trip".into(),
        ));
    }

    let mut tx = pool.begin().await?;
    // Compare-and-swap on the old wrap: a protection or password change that
    // landed meanwhile wins, and this one is refused.
    let done = sqlx::query(
        "UPDATE spaces SET encrypted_data_key = ?, salt = ?
         WHERE id = ? AND encryption_mode = 'password' AND encrypted_data_key = ?",
    )
    .bind(&wrapped)
    .bind(&salt)
    .bind(&space.id)
    .bind(&space.encrypted_data_key)
    .execute(&mut *tx)
    .await?;
    if done.rows_affected() != 1 {
        return Err(AppError::Conflict(
            "The space's protection changed meanwhile. Try again.".into(),
        ));
    }
    mark_used(&mut tx, OWNER_SPACE, &space.id).await?;
    tx.commit().await?;

    unlock.clear_space_unlocks(&space.id);
    unlock.insert_space_key(&space.id, &DataKey::from_bytes(data_key.as_ref()));
    unlock.mark_space_unlocked_by(&space.id, actor_id);
    tracing::warn!(space_id = %space.id, user_id = %actor_id,
        "Space password reset with the recovery key");
    Ok(())
}
