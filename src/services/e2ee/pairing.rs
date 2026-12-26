//! Pairing a new device (e2ee.md §11.2): commit–reveal, so a server in the
//! middle gets one one-in-a-million guess per attempt.
//!
//! 1. The new device, signed in with a *pending* token, posts
//!    `commitment = SHA-256("irondrive/v1/pairing-commit" ‖ keys ‖ R)`.
//! 2. One of the account's clients posts a random `N`. Only once per
//!    pairing, and only that client can approve it later.
//! 3. The new device reveals its keys and `R`. The server checks them
//!    against the commitment (so does the approving client).
//! 4. Both screens show six digits from `keys ‖ R ‖ N`, or the approving
//!    client scans the QR code with `SHA-256("irondrive/v1/pairing-qr" ‖
//!    keys)`. The approving client then calls approve (`devices.rs`).
//!
//! A new commitment replaces the device's earlier pairing (a new attempt);
//! attempts are rate limited per device.

use chrono::{Duration, Utc};
use irondrive_crypto::codes::{check_pairing_commitment, PAIRING_SECRET_LEN};
use rocket::http::Status;
use serde::{Deserialize, Serialize};
use uuid::Uuid;

use super::devices::{valid_kind, KeysIn};
use super::{account, b64, coded, malformed};
use crate::db::DbPool;
use crate::errors::AppError;

/// How long a pairing can take.
pub const PAIRING_MINUTES: i64 = 10;

fn not_ready() -> AppError {
    AppError::Conflict(
        "This pairing has moved on or expired. Start again on the new device.".into(),
    )
}

fn secret(field: &str, bytes: &[u8]) -> Result<[u8; PAIRING_SECRET_LEN], AppError> {
    bytes.try_into().map_err(|_| malformed(field))
}

#[derive(Debug, Clone, Deserialize)]
pub struct CommitRequest {
    #[serde(with = "b64")]
    pub commitment: Vec<u8>,
    /// `app` or `browser`.
    pub kind: String,
}

#[derive(Debug, Clone, Serialize)]
pub struct Started {
    pub pairing_id: String,
    pub expires_at: String,
}

/// Step 1, by the pending device.
pub async fn commit(
    pool: &DbPool,
    user_id: &str,
    device_id: &str,
    req: &CommitRequest,
) -> Result<Started, AppError> {
    account::find(pool, user_id)
        .await?
        .ok_or_else(super::not_set_up)?;
    secret("commitment", &req.commitment)?;
    let kind = valid_kind(&req.kind)?;
    let id = Uuid::new_v4().to_string();
    let expires_at = (Utc::now() + Duration::minutes(PAIRING_MINUTES))
        .format("%Y-%m-%dT%H:%M:%SZ")
        .to_string();
    let mut tx = pool.begin().await?;
    sqlx::query("DELETE FROM device_pairings WHERE device_id = ?")
        .bind(device_id)
        .execute(&mut *tx)
        .await?;
    let created = sqlx::query(
        "INSERT INTO device_pairings (id, device_id, user_id, kind, commitment, state, expires_at)
         SELECT ?, id, user_id, ?, ?, 'committed', ? FROM devices
         WHERE id = ? AND user_id = ? AND state = 'pending'",
    )
    .bind(&id)
    .bind(kind)
    .bind(&req.commitment)
    .bind(&expires_at)
    .bind(device_id)
    .bind(user_id)
    .execute(&mut *tx)
    .await?;
    if created.rows_affected() != 1 {
        return Err(AppError::Conflict(
            "This device isn't waiting for approval.".into(),
        ));
    }
    tx.commit().await?;
    Ok(Started {
        pairing_id: id,
        expires_at,
    })
}

#[derive(Debug, Clone, Deserialize)]
pub struct NonceRequest {
    pub pairing_id: String,
    #[serde(with = "b64")]
    pub nonce: Vec<u8>,
}

/// Step 2, by one of the account's clients (token hash `approver`).
pub async fn nonce(
    pool: &DbPool,
    user_id: &str,
    device_id: &str,
    approver: &str,
    req: &NonceRequest,
) -> Result<(), AppError> {
    secret("nonce", &req.nonce)?;
    let done = sqlx::query(sqlx::AssertSqlSafe(format!(
        "UPDATE device_pairings SET nonce = ?, approver_token = ?, state = 'nonce'
         WHERE id = ? AND device_id = ? AND user_id = ? AND state = 'committed'
           AND expires_at > {}",
        super::NOW
    )))
    .bind(&req.nonce)
    .bind(approver)
    .bind(&req.pairing_id)
    .bind(device_id)
    .bind(user_id)
    .execute(pool)
    .await?;
    if done.rows_affected() != 1 {
        return Err(not_ready());
    }
    Ok(())
}

#[derive(Debug, Clone, Deserialize)]
pub struct RevealRequest {
    pub pairing_id: String,
    pub keys: KeysIn,
    #[serde(with = "b64")]
    pub r: Vec<u8>,
}

/// Step 3, by the pending device.
pub async fn reveal(
    pool: &DbPool,
    user_id: &str,
    device_id: &str,
    req: &RevealRequest,
) -> Result<(), AppError> {
    let r = secret("r", &req.r)?;
    let keys = req.keys.check()?;
    let commitment: Vec<u8> = sqlx::query_scalar(sqlx::AssertSqlSafe(format!(
        "SELECT commitment FROM device_pairings
         WHERE id = ? AND device_id = ? AND user_id = ? AND state = 'nonce' AND expires_at > {}",
        super::NOW
    )))
    .bind(&req.pairing_id)
    .bind(device_id)
    .bind(user_id)
    .fetch_optional(pool)
    .await?
    .ok_or_else(not_ready)?;
    if !check_pairing_commitment(&commitment, &keys, &r) {
        return Err(coded(
            Status::UnprocessableEntity,
            "bad_commitment",
            "These keys aren't the ones this device committed to.",
        ));
    }
    let done = sqlx::query(
        "UPDATE device_pairings SET sig_alg = ?, sig_pub = ?, kem_id = ?, kem_pub = ?, r = ?,
             state = 'revealed'
         WHERE id = ? AND state = 'nonce'",
    )
    .bind(i64::from(req.keys.sig_alg))
    .bind(&req.keys.sig_pub)
    .bind(i64::from(req.keys.kem_id))
    .bind(&req.keys.kem_pub)
    .bind(&r[..])
    .bind(&req.pairing_id)
    .execute(pool)
    .await?;
    if done.rows_affected() != 1 {
        return Err(not_ready());
    }
    Ok(())
}

/// A pairing as both sides poll it.
#[derive(Debug, Clone, Serialize, sqlx::FromRow)]
pub struct PairingOut {
    pub pairing_id: String,
    pub device_id: String,
    pub device_name: String,
    pub kind: String,
    pub state: String,
    #[serde(with = "b64")]
    pub commitment: Vec<u8>,
    #[serde(with = "b64::opt")]
    pub nonce: Option<Vec<u8>>,
    pub sig_alg: Option<i64>,
    #[serde(with = "b64::opt")]
    pub sig_pub: Option<Vec<u8>>,
    pub kem_id: Option<i64>,
    #[serde(with = "b64::opt")]
    pub kem_pub: Option<Vec<u8>>,
    #[serde(with = "b64::opt")]
    pub r: Option<Vec<u8>>,
    pub expires_at: String,
}

/// The device's open pairing; `404` if there's none.
pub async fn get(pool: &DbPool, user_id: &str, device_id: &str) -> Result<PairingOut, AppError> {
    sqlx::query_as::<_, PairingOut>(sqlx::AssertSqlSafe(format!(
        "SELECT p.id AS pairing_id, p.device_id, d.name AS device_name, p.kind, p.state,
                p.commitment, p.nonce, p.sig_alg, p.sig_pub, p.kem_id, p.kem_pub, p.r,
                p.expires_at
         FROM device_pairings p JOIN devices d ON d.id = p.device_id
         WHERE p.device_id = ? AND p.user_id = ? AND p.expires_at > {}",
        super::NOW
    )))
    .bind(device_id)
    .bind(user_id)
    .fetch_optional(pool)
    .await?
    .ok_or(AppError::NotFound)
}

/// Pending tokens that were never approved, and stale pairings.
pub async fn prune(pool: &DbPool) -> Result<(), AppError> {
    sqlx::query(sqlx::AssertSqlSafe(format!(
        "DELETE FROM device_pairings WHERE expires_at < {}",
        super::NOW
    )))
    .execute(pool)
    .await?;
    sqlx::query(
        "DELETE FROM devices WHERE state = 'pending'
         AND created_at < strftime('%Y-%m-%dT%H:%M:%SZ', 'now', '-1 day')",
    )
    .execute(pool)
    .await?;
    Ok(())
}
