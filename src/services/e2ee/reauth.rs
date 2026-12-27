//! Confirming it's you before removing another device that can open the
//! account's files (docs/design/e2ee.md §10.4).
//!
//! A device with a slot opens the ARK. Without this, whoever holds one
//! device (a stolen laptop that's still signed in) could remove every other
//! device and its slot, so the owner couldn't get back in or see what
//! happened from them. Removing a *different* device that has a slot, or
//! signing out everywhere else while one does, therefore needs one of:
//!
//! - the login password (for accounts with `login: "client"` that's the
//!   auth key, as everywhere in the API). It works whether or not the
//!   password slot is on, because the password still signs you in;
//! - a recovery-key proof: the recovery key's signature over a fresh
//!   challenge from `POST /api/v1/e2ee/reauth`, as the recovery-challenge
//!   record (§4.10). These challenges live in their own table, so one made
//!   here is never accepted by the recovery sign-in. Each is made for one
//!   [`Action`] (removing one device, or signing out everywhere else),
//!   lasts 10 minutes, and is used up by the first attempt, right or wrong.
//!
//! A device removing itself (signing out) needs neither. Attempts share the
//! `unlock:<user>` rate limit with the other password checks.

use chrono::{Duration, Utc};
use irondrive_crypto::records::RecoveryChallenge;
use irondrive_crypto::sign::{VerifyingKey, SIG_ALG_ED25519};
use rocket::http::Status;
use serde::{Deserialize, Serialize};
use uuid::Uuid;

use super::{b64, coded, stored_id, NOW, OWNER_E2EE, RECOVERY_V2};
use crate::db::DbPool;
use crate::errors::AppError;
use crate::routes::encryption::{UNLOCK_ATTEMPTS, UNLOCK_WINDOW_SECS};
use crate::services::auth_service;
use crate::services::rate_limit::RateLimiter;

/// How long a challenge can be answered.
const CHALLENGE_MINUTES: i64 = 10;

/// What a request that removes devices may carry. No `Debug`: it holds a
/// password.
#[derive(Deserialize, Default)]
pub struct Reauth {
    /// The login password (the auth key for client-login accounts).
    #[serde(default)]
    pub password: Option<String>,
    #[serde(default)]
    pub recovery_proof: Option<RecoveryProof>,
}

/// The recovery key's answer to a challenge from [`start`].
#[derive(Deserialize)]
pub struct RecoveryProof {
    pub challenge_id: String,
    /// Base64 signature over the recovery-challenge record.
    pub signature: String,
}

/// What a confirmation is for. A recovery-key challenge is made for one
/// action and only confirms that one.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Action {
    /// Removing the device with this ID.
    RemoveDevice(String),
    /// Signing out every other session and device.
    SignOutOthers,
}

impl Action {
    /// As stored with the challenge.
    fn key(&self) -> String {
        match self {
            Action::RemoveDevice(id) => format!("remove_device:{id}"),
            Action::SignOutOthers => "sign_out_others".to_string(),
        }
    }
}

/// The body of `POST /api/v1/e2ee/reauth`:
/// `{"action": "remove_device", "device_id"}` or
/// `{"action": "sign_out_others"}`.
#[derive(Debug, Deserialize)]
pub struct ChallengeRequest {
    pub action: String,
    #[serde(default)]
    pub device_id: Option<String>,
}

impl ChallengeRequest {
    pub fn action(&self) -> Result<Action, AppError> {
        match (self.action.as_str(), &self.device_id) {
            ("remove_device", Some(id)) if !id.trim().is_empty() => {
                Ok(Action::RemoveDevice(id.trim().to_string()))
            }
            ("sign_out_others", None) => Ok(Action::SignOutOthers),
            _ => Err(AppError::Validation(
                "action must be remove_device (with device_id) or sign_out_others.".into(),
            )),
        }
    }
}

/// `403 reauth_required`.
pub fn required() -> AppError {
    coded(
        Status::Forbidden,
        "reauth_required",
        "Confirm with your password (or your recovery key) to sign out a device that can open your end-to-end encrypted files.",
    )
}

/// Whether this device of `user_id` holds a slot.
pub async fn holds_slot(pool: &DbPool, user_id: &str, device_id: &str) -> Result<bool, AppError> {
    let found: Option<i64> = sqlx::query_scalar(
        "SELECT 1 FROM e2ee_slots WHERE user_id = ? AND kind = 1 AND recipient_id = ? LIMIT 1",
    )
    .bind(user_id)
    .bind(device_id)
    .fetch_optional(pool)
    .await?;
    Ok(found.is_some())
}

/// The IDs of `user_id`'s devices that hold a slot.
pub async fn slot_devices(pool: &DbPool, user_id: &str) -> Result<Vec<String>, AppError> {
    Ok(sqlx::query_scalar(
        "SELECT s.recipient_id FROM e2ee_slots s JOIN devices d ON d.id = s.recipient_id
         WHERE s.user_id = ? AND s.kind = 1",
    )
    .bind(user_id)
    .fetch_all(pool)
    .await?)
}

/// Whether any device of `user_id` other than the one whose token hashes to
/// `keep` holds a slot.
pub async fn others_hold_slots(
    pool: &DbPool,
    user_id: &str,
    keep: Option<&str>,
) -> Result<bool, AppError> {
    let found: Option<i64> = sqlx::query_scalar(
        "SELECT 1 FROM e2ee_slots s JOIN devices d ON d.id = s.recipient_id AND d.user_id = s.user_id
         WHERE s.user_id = ? AND s.kind = 1 AND d.token_hash IS NOT ? LIMIT 1",
    )
    .bind(user_id)
    .bind(keep)
    .fetch_optional(pool)
    .await?;
    Ok(found.is_some())
}

/// Check the proof in `reauth` for `action`: `reauth_required` without
/// one, `bad_passphrase` if it's wrong (or a recovery-key proof made for
/// another action), `rate_limited` after too many tries.
pub async fn confirm(
    pool: &DbPool,
    rate_limiter: &RateLimiter,
    user_id: &str,
    reauth: Option<&Reauth>,
    action: &Action,
) -> Result<(), AppError> {
    let Some(reauth) = reauth.filter(|r| r.password.is_some() || r.recovery_proof.is_some()) else {
        return Err(required());
    };
    if !rate_limiter.check(
        &format!("unlock:{user_id}"),
        UNLOCK_ATTEMPTS,
        UNLOCK_WINDOW_SECS,
    ) {
        return Err(AppError::RateLimited);
    }
    match (&reauth.password, &reauth.recovery_proof) {
        (Some(password), _) => auth_service::verify_user_password(pool, user_id, password).await,
        (None, Some(proof)) => check_proof(pool, user_id, proof, action).await,
        (None, None) => Err(required()),
    }
}

/// A challenge for the recovery key.
#[derive(Debug, Clone, Serialize)]
pub struct Challenge {
    pub challenge_id: String,
    #[serde(with = "b64")]
    pub challenge: Vec<u8>,
    pub user_id: String,
    pub recovery_id: String,
    /// The recovery key row's salt, to derive its keys.
    #[serde(with = "b64")]
    pub salt: Vec<u8>,
    /// What it confirms, as asked.
    pub action: String,
}

/// A new challenge for the account's current recovery key, good for
/// `action` only; `404` if the account has no recovery key.
pub async fn start(pool: &DbPool, user_id: &str, action: &Action) -> Result<Challenge, AppError> {
    let row: Option<(String, Vec<u8>)> = sqlx::query_as(
        "SELECT s.recipient_id, r.salt FROM e2ee_accounts a
         JOIN recovery_keys r ON r.owner_type = ? AND r.owner_id = a.user_id AND r.version = ?
              AND r.signing_public_key IS NOT NULL
         JOIN e2ee_slots s ON s.user_id = a.user_id AND s.kind = 3 AND s.ark_version = a.ark_version
         WHERE a.user_id = ?",
    )
    .bind(OWNER_E2EE)
    .bind(RECOVERY_V2)
    .bind(user_id)
    .fetch_optional(pool)
    .await?;
    let (recovery_id, salt) = row.ok_or(AppError::NotFound)?;
    let challenge: [u8; 32] = crate::utils::rng::random_array();
    let id = Uuid::new_v4().to_string();
    let expires = (Utc::now() + Duration::minutes(CHALLENGE_MINUTES))
        .format("%Y-%m-%dT%H:%M:%SZ")
        .to_string();
    let mut tx = pool.begin().await?;
    sqlx::query(sqlx::AssertSqlSafe(format!(
        "DELETE FROM e2ee_reauth_challenges WHERE expires_at < {NOW}"
    )))
    .execute(&mut *tx)
    .await?;
    sqlx::query(
        "INSERT INTO e2ee_reauth_challenges (id, user_id, recovery_id, challenge, action, expires_at)
         VALUES (?, ?, ?, ?, ?, ?)",
    )
    .bind(&id)
    .bind(user_id)
    .bind(&recovery_id)
    .bind(&challenge[..])
    .bind(action.key())
    .bind(&expires)
    .execute(&mut *tx)
    .await?;
    tx.commit().await?;
    Ok(Challenge {
        challenge_id: id,
        challenge: challenge.to_vec(),
        user_id: user_id.to_string(),
        recovery_id,
        salt,
        action: action.key(),
    })
}

/// Use up the challenge and check the signature against the account's
/// recovery key, which must still be the one the challenge was made for,
/// and the challenge must be for `action`.
async fn check_proof(
    pool: &DbPool,
    user_id: &str,
    proof: &RecoveryProof,
    action: &Action,
) -> Result<(), AppError> {
    let signature = b64::decode(proof.signature.trim()).ok_or(AppError::BadPassphrase)?;
    // Used once, right or wrong: one statement takes it, so two requests
    // with the same challenge can't both read it.
    let row: Option<(String, Vec<u8>, String, bool)> =
        sqlx::query_as(sqlx::AssertSqlSafe(format!(
            "DELETE FROM e2ee_reauth_challenges WHERE id = ? AND user_id = ?
         RETURNING recovery_id, challenge, action, expires_at > {NOW}"
        )))
        .bind(&proof.challenge_id)
        .bind(user_id)
        .fetch_optional(pool)
        .await?;
    let (recovery_id, challenge) = match row {
        Some((recovery_id, challenge, made_for, true)) if made_for == action.key() => {
            (recovery_id, challenge)
        }
        _ => return Err(AppError::BadPassphrase),
    };

    let key: Option<(Vec<u8>,)> = sqlx::query_as(
        "SELECT r.signing_public_key FROM recovery_keys r
         JOIN e2ee_accounts a ON a.user_id = r.owner_id
         JOIN e2ee_slots s ON s.user_id = a.user_id AND s.kind = 3 AND s.ark_version = a.ark_version
         WHERE r.owner_type = ? AND r.owner_id = ? AND r.version = ? AND s.recipient_id = ?
               AND r.signing_public_key IS NOT NULL",
    )
    .bind(OWNER_E2EE)
    .bind(user_id)
    .bind(RECOVERY_V2)
    .bind(&recovery_id)
    .fetch_optional(pool)
    .await?;
    let (key,) = key.ok_or(AppError::BadPassphrase)?;
    let key =
        VerifyingKey::from_bytes(SIG_ALG_ED25519, &key).map_err(|_| AppError::BadPassphrase)?;
    let record = RecoveryChallenge {
        user_id: stored_id(user_id)?,
        recovery_id: stored_id(&recovery_id)?,
        challenge: challenge
            .as_slice()
            .try_into()
            .map_err(|_| AppError::BadPassphrase)?,
    };
    record
        .verify(&key, &signature)
        .map_err(|_| AppError::BadPassphrase)
}
