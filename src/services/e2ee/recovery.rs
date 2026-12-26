//! Recovery key v2 (e2ee.md §11.1).
//!
//! The key is made on the client and never sent. The server keeps its two
//! public keys (`recovery_keys.public_key` for X-Wing, `signing_public_key`
//! for Ed25519) and the recovery slot, a seal of the ARK to the X-Wing key.
//!
//! Signing in with it, signed out:
//!
//! 1. `start`: a 32-byte challenge, and the IDs and salt the client needs to
//!    derive the keys. Unknown or unsuitable usernames get made-up values in
//!    the same shape, so the answer doesn't tell which names exist.
//! 2. `open`: the recovery key's Ed25519 signature over the labelled
//!    challenge record, checked against the stored public key. Only then is
//!    the recovery slot handed out, with the account's bundle and
//!    `enc_private`.
//! 3. `finish`: a new password slot and login verifier, signed by the account
//!    key (which the client could only get by opening the ARK). One
//!    transaction stores them, signs out every session and device, and
//!    records a security notice.

use chrono::{Duration, Utc};
use hmac::{Hmac, KeyInit, Mac};
use irondrive_crypto::encode::Id;
use irondrive_crypto::records::{PublicKeys, RecoveryChallenge};
use irondrive_crypto::seal::KEM_XWING;
use irondrive_crypto::sign::{VerifyingKey, SIG_ALG_ED25519};
use irondrive_crypto::slots::{SlotKind, SlotRecord};
use serde::{Deserialize, Serialize};
use sha2::Sha256;
use sqlx::SqliteConnection;
use uuid::Uuid;

use super::records::{BundleOut, SlotIn, SlotRow};
use super::{b64, events, invalid, malformed, stored_id, OWNER_E2EE, RECOVERY_V2};
use crate::config::AppConfig;
use crate::db::DbPool;
use crate::errors::AppError;

/// Length of a recovery row salt.
pub const SALT_LEN: usize = 16;
/// How long a challenge can be used.
pub const CHALLENGE_MINUTES: i64 = 10;

// ---------------------------------------------------------------------------
// Storing the key
// ---------------------------------------------------------------------------

/// A new recovery key in a request: its public keys and row salt, and the
/// recovery slot (kind 3, `recipient_id` = the recovery ID).
#[derive(Debug, Clone, Deserialize)]
pub struct RecoveryKeyIn {
    #[serde(with = "b64")]
    pub salt: Vec<u8>,
    /// X-Wing, 1216 bytes.
    #[serde(with = "b64")]
    pub public_key: Vec<u8>,
    /// Ed25519, 32 bytes.
    #[serde(with = "b64")]
    pub signing_public_key: Vec<u8>,
    pub slot: SlotIn,
}

/// A recovery key that passed its checks.
pub struct CheckedRecoveryKey {
    pub slot: SlotRecord,
    pub slot_signature: Vec<u8>,
    pub salt: Vec<u8>,
    pub public_key: Vec<u8>,
    pub signing_public_key: Vec<u8>,
}

impl RecoveryKeyIn {
    pub fn check(
        &self,
        user_id: &Id,
        ark_version: u32,
        account: &VerifyingKey,
    ) -> Result<CheckedRecoveryKey, AppError> {
        if self.salt.len() != SALT_LEN {
            return Err(malformed("recovery_key.salt"));
        }
        PublicKeys::from_parts(
            SIG_ALG_ED25519,
            &self.signing_public_key,
            KEM_XWING,
            &self.public_key,
        )
        .map_err(|e| invalid("recovery_key", e))?;
        let slot = self.slot.check(user_id, ark_version, account)?;
        if slot.kind != SlotKind::Recovery {
            return Err(malformed("recovery_key.slot.kind"));
        }
        Ok(CheckedRecoveryKey {
            slot,
            slot_signature: self.slot.signature.clone(),
            salt: self.salt.clone(),
            public_key: self.public_key.clone(),
            signing_public_key: self.signing_public_key.clone(),
        })
    }
}

/// Store the slot and the `recovery_keys` row, replacing an older row.
pub async fn store_in(
    conn: &mut SqliteConnection,
    user_id: &str,
    key: &CheckedRecoveryKey,
) -> Result<(), AppError> {
    super::records::insert_slot(conn, user_id, &key.slot, &key.slot_signature).await?;
    sqlx::query(
        "INSERT INTO recovery_keys (owner_type, owner_id, version, salt, wrapped_key, created_by,
             public_key, signing_public_key)
         VALUES (?, ?, ?, ?, ?, ?, ?, ?)
         ON CONFLICT (owner_type, owner_id) DO UPDATE SET
             version = excluded.version, salt = excluded.salt,
             wrapped_key = excluded.wrapped_key, created_by = excluded.created_by,
             public_key = excluded.public_key, signing_public_key = excluded.signing_public_key,
             created_at = datetime('now'), last_used_at = NULL",
    )
    .bind(OWNER_E2EE)
    .bind(user_id)
    .bind(RECOVERY_V2)
    .bind(&key.salt)
    .bind(&key.slot.sealed_ark)
    .bind(user_id)
    .bind(&key.public_key)
    .bind(&key.signing_public_key)
    .execute(&mut *conn)
    .await?;
    sqlx::query(sqlx::AssertSqlSafe(format!(
        "UPDATE e2ee_accounts SET no_recovery_at = NULL, recovery_needed = 0, updated_at = {}
         WHERE user_id = ?",
        super::NOW
    )))
    .bind(user_id)
    .execute(&mut *conn)
    .await?;
    Ok(())
}

pub async fn remove_in(conn: &mut SqliteConnection, user_id: &str) -> Result<(), AppError> {
    sqlx::query("DELETE FROM recovery_keys WHERE owner_type = ? AND owner_id = ?")
        .bind(OWNER_E2EE)
        .bind(user_id)
        .execute(&mut *conn)
        .await?;
    Ok(())
}

/// The account's recovery key as its owner sees it.
#[derive(Debug, Clone, Serialize, sqlx::FromRow)]
pub struct RecoveryKeyOut {
    pub recovery_id: String,
    #[serde(with = "b64")]
    pub salt: Vec<u8>,
    #[serde(with = "b64")]
    pub public_key: Vec<u8>,
    #[serde(with = "b64")]
    pub signing_public_key: Vec<u8>,
    pub created_at: String,
    pub last_used_at: Option<String>,
}

/// The recovery key of the account's current ARK, if any.
pub async fn status<'c, E>(db: E, user_id: &str) -> Result<Option<RecoveryKeyOut>, AppError>
where
    E: sqlx::Executor<'c, Database = sqlx::Sqlite>,
{
    Ok(sqlx::query_as::<_, RecoveryKeyOut>(
        "SELECT s.recipient_id AS recovery_id, r.salt, r.public_key, r.signing_public_key,
                r.created_at, r.last_used_at
         FROM recovery_keys r
         JOIN e2ee_accounts a ON a.user_id = r.owner_id
         JOIN e2ee_slots s ON s.user_id = a.user_id AND s.kind = 3
              AND s.ark_version = a.ark_version
         WHERE r.owner_type = 'e2ee_account' AND r.owner_id = ? AND r.version = 2
           AND r.public_key IS NOT NULL AND r.signing_public_key IS NOT NULL",
    )
    .bind(user_id)
    .fetch_optional(db)
    .await?)
}

// ---------------------------------------------------------------------------
// Signing in with the key
// ---------------------------------------------------------------------------

/// Step 1: what the client needs to derive the keys and sign.
#[derive(Debug, Clone, Serialize)]
pub struct Challenge {
    pub challenge_id: String,
    #[serde(with = "b64")]
    pub challenge: Vec<u8>,
    pub user_id: String,
    pub recovery_id: String,
    #[serde(with = "b64")]
    pub salt: Vec<u8>,
}

/// A stable made-up UUID (version 4 bits set) or salt for `username`.
fn made_up(config: &AppConfig, what: &str, username: &str) -> [u8; 16] {
    let key = config.derive_subkey("e2ee-recovery-made-up");
    let mut mac = Hmac::<Sha256>::new_from_slice(&key).expect("HMAC takes keys of any length");
    mac.update(what.as_bytes());
    mac.update(&[0]);
    mac.update(username.trim().as_bytes());
    let mut out = [0u8; 16];
    out.copy_from_slice(&mac.finalize().into_bytes()[..16]);
    out
}

fn made_up_uuid(config: &AppConfig, what: &str, username: &str) -> String {
    uuid::Builder::from_random_bytes(made_up(config, what, username))
        .into_uuid()
        .to_string()
}

/// Step 1. Every name costs the same: the made-up values are worked out
/// each time, and every answer stores a challenge (a name without a
/// recovery key gets one with no user, which never verifies), so neither
/// the answer nor its timing tells which names have a recovery key.
pub async fn start(
    pool: &DbPool,
    config: &AppConfig,
    username: &str,
) -> Result<Challenge, AppError> {
    let challenge: [u8; 32] = crate::utils::rng::random_array();
    let id = Uuid::new_v4().to_string();
    let made_up = Challenge {
        challenge_id: id.clone(),
        challenge: challenge.to_vec(),
        user_id: made_up_uuid(config, "user", username),
        recovery_id: made_up_uuid(config, "recovery", username),
        salt: made_up(config, "salt", username).to_vec(),
    };
    let row: Option<(String, String, Vec<u8>, i64)> = sqlx::query_as(
        "SELECT u.id, s.recipient_id, r.salt, a.ark_version
         FROM users u
         JOIN e2ee_accounts a ON a.user_id = u.id
         JOIN recovery_keys r ON r.owner_type = 'e2ee_account' AND r.owner_id = u.id
              AND r.version = 2 AND r.signing_public_key IS NOT NULL
         JOIN e2ee_slots s ON s.user_id = u.id AND s.kind = 3 AND s.ark_version = a.ark_version
         WHERE u.username = ? AND u.is_active = 1",
    )
    .bind(username.trim())
    .fetch_optional(pool)
    .await?;
    let (owner, ark_version, answer) = match row {
        Some((user_id, recovery_id, salt, ark_version)) => (
            Some(user_id.clone()),
            ark_version,
            Challenge {
                user_id,
                recovery_id,
                salt,
                ..made_up
            },
        ),
        None => (None, 0, made_up),
    };
    let expires = (Utc::now() + Duration::minutes(CHALLENGE_MINUTES))
        .format("%Y-%m-%dT%H:%M:%SZ")
        .to_string();
    let mut tx = pool.begin().await?;
    sqlx::query(sqlx::AssertSqlSafe(format!(
        "DELETE FROM e2ee_recovery_challenges WHERE expires_at < {}",
        super::NOW
    )))
    .execute(&mut *tx)
    .await?;
    sqlx::query(
        "INSERT INTO e2ee_recovery_challenges (id, user_id, recovery_id, ark_version, challenge,
             expires_at)
         VALUES (?, ?, ?, ?, ?, ?)",
    )
    .bind(&id)
    .bind(&owner)
    .bind(&answer.recovery_id)
    .bind(ark_version)
    .bind(&challenge[..])
    .bind(&expires)
    .execute(&mut *tx)
    .await?;
    tx.commit().await?;
    Ok(answer)
}

#[derive(sqlx::FromRow)]
struct ChallengeRow {
    user_id: String,
    recovery_id: String,
    ark_version: i64,
}

/// A verified challenge of a real account (step 3).
async fn verified_challenge(pool: &DbPool, id: &str) -> Result<ChallengeRow, AppError> {
    sqlx::query_as::<_, ChallengeRow>(sqlx::AssertSqlSafe(format!(
        "SELECT user_id, recovery_id, ark_version FROM e2ee_recovery_challenges
         WHERE id = ? AND user_id IS NOT NULL AND expires_at > {} AND verified_at IS NOT NULL",
        super::NOW,
    )))
    .bind(id)
    .fetch_optional(pool)
    .await?
    .ok_or(AppError::BadPassphrase)
}

/// A challenge waiting for its signature, with the key to check it against
/// (none for a name without a recovery key).
#[derive(sqlx::FromRow)]
struct OpenRow {
    user_id: Option<String>,
    recovery_id: String,
    ark_version: i64,
    challenge: Vec<u8>,
    signing_public_key: Option<Vec<u8>>,
}

/// What a challenge without a recovery key is checked against, so that
/// answer takes as long as a wrong signature on a real one: the Ed25519 base
/// point, a valid key nobody signs challenges with.
const STAND_IN_KEY: [u8; 32] = [
    0x58, 0x66, 0x66, 0x66, 0x66, 0x66, 0x66, 0x66, 0x66, 0x66, 0x66, 0x66, 0x66, 0x66, 0x66, 0x66,
    0x66, 0x66, 0x66, 0x66, 0x66, 0x66, 0x66, 0x66, 0x66, 0x66, 0x66, 0x66, 0x66, 0x66, 0x66, 0x66,
];

fn stand_in_key() -> Result<VerifyingKey, AppError> {
    VerifyingKey::from_bytes(SIG_ALG_ED25519, &STAND_IN_KEY)
        .map_err(|_| AppError::Internal("Stand-in recovery key doesn't parse".into()))
}

/// Step 2: what the recovery key opens.
#[derive(Debug, Clone, Serialize)]
pub struct Opened {
    pub user_id: String,
    pub login: String,
    pub kdf_version: i64,
    pub ark_version: i64,
    pub key_version: i64,
    pub bundle: BundleOut,
    #[serde(with = "b64")]
    pub enc_private: Vec<u8>,
    /// The recovery slot: the ARK sealed to the recovery key.
    pub slot: SlotRow,
}

/// Check the recovery key's signature over the challenge. Anything wrong,
/// including a challenge that doesn't exist, is `bad_passphrase`.
pub async fn open(pool: &DbPool, challenge_id: &str, signature: &[u8]) -> Result<Opened, AppError> {
    let row = sqlx::query_as::<_, OpenRow>(sqlx::AssertSqlSafe(format!(
        "SELECT c.user_id, c.recovery_id, c.ark_version, c.challenge, r.signing_public_key
         FROM e2ee_recovery_challenges c
         LEFT JOIN recovery_keys r ON r.owner_type = 'e2ee_account' AND r.owner_id = c.user_id
              AND r.version = 2
         WHERE c.id = ? AND c.expires_at > {} AND c.verified_at IS NULL",
        super::NOW,
    )))
    .bind(challenge_id)
    .fetch_optional(pool)
    .await?
    .ok_or(AppError::BadPassphrase)?;
    let key = row
        .signing_public_key
        .as_deref()
        .and_then(|k| VerifyingKey::from_bytes(SIG_ALG_ED25519, k).ok());
    let record = RecoveryChallenge {
        user_id: match &row.user_id {
            Some(id) => stored_id(id)?,
            None => Id::NIL,
        },
        recovery_id: stored_id(&row.recovery_id)?,
        challenge: row
            .challenge
            .as_slice()
            .try_into()
            .map_err(|_| AppError::BadPassphrase)?,
    };
    let verified = match &key {
        Some(k) => record.verify(k, signature).is_ok(),
        None => {
            // No recovery key behind it: check anyway, so this answer
            // takes as long as a wrong signature.
            let _ = std::hint::black_box(record.verify(&stand_in_key()?, signature));
            false
        }
    };
    let Some(user_id) = row.user_id else {
        return Err(AppError::BadPassphrase);
    };
    if !verified {
        tracing::info!(user_id = %user_id, "Recovery key signature didn't verify");
        return Err(AppError::BadPassphrase);
    }
    let ch = ChallengeRow {
        user_id,
        recovery_id: row.recovery_id,
        ark_version: row.ark_version,
    };

    let account = super::account::find(pool, &ch.user_id)
        .await?
        .filter(|a| a.ark_version == ch.ark_version)
        .ok_or(AppError::BadPassphrase)?;
    let slot = super::records::slots(pool, &ch.user_id)
        .await?
        .into_iter()
        .find(|s| {
            s.kind == 3 && s.ark_version == ch.ark_version && s.recipient_id == ch.recovery_id
        })
        .ok_or(AppError::BadPassphrase)?;
    let bundle = super::records::bundle(pool, &ch.user_id, account.key_version).await?;

    let mut tx = pool.begin().await?;
    let done = sqlx::query(sqlx::AssertSqlSafe(format!(
        "UPDATE e2ee_recovery_challenges SET verified_at = {} WHERE id = ? AND verified_at IS NULL",
        super::NOW
    )))
    .bind(challenge_id)
    .execute(&mut *tx)
    .await?;
    if done.rows_affected() != 1 {
        return Err(AppError::BadPassphrase);
    }
    mark_used(&mut tx, &ch.user_id).await?;
    tx.commit().await?;
    Ok(Opened {
        user_id: ch.user_id.clone(),
        login: account.login,
        kdf_version: account.kdf_version,
        ark_version: account.ark_version,
        key_version: account.key_version,
        bundle: bundle.public(&ch.user_id),
        enc_private: bundle.enc_private,
        slot,
    })
}

async fn mark_used(conn: &mut SqliteConnection, user_id: &str) -> Result<(), AppError> {
    sqlx::query(
        "UPDATE recovery_keys SET last_used_at = datetime('now')
         WHERE owner_type = 'e2ee_account' AND owner_id = ?",
    )
    .bind(user_id)
    .execute(&mut *conn)
    .await?;
    Ok(())
}

/// Step 3: the new way in.
#[derive(Debug, Clone, Deserialize)]
pub struct FinishRequest {
    pub challenge_id: String,
    /// Salt of the new password slot (and login, for client-login accounts).
    #[serde(with = "b64")]
    pub kdf_salt: Vec<u8>,
    /// The new auth key, for client-login accounts.
    #[serde(default)]
    pub auth_key: Option<String>,
    /// The new password slot. Leave it out to open files only with devices
    /// and the recovery key from now on.
    #[serde(default)]
    pub password_slot: Option<SlotIn>,
    /// Two-password accounts: a new login password too, if that's forgotten
    /// as well.
    #[serde(default)]
    pub new_login_password: Option<String>,
}

/// What a finished recovery signed out.
pub struct Finished {
    pub user_id: String,
    pub signed_out: crate::services::sign_out::SignedOut,
}

pub async fn finish(pool: &DbPool, req: &FinishRequest) -> Result<Finished, AppError> {
    let ch = verified_challenge(pool, &req.challenge_id).await?;
    let account = super::account::find(pool, &ch.user_id)
        .await?
        .ok_or(AppError::BadPassphrase)?;
    if account.ark_version != ch.ark_version {
        return Err(super::changed_meanwhile());
    }
    let new_salt = super::password::check_salt(&req.kdf_salt)?;
    let user_id = ch.user_id.clone();
    // The cheap checks first: hashing the new verifier is the slow part.
    let slot = match &req.password_slot {
        Some(s) => Some(super::password::check_password_slot(pool, &account, s).await?),
        None => None,
    };
    let new_hash = super::password::new_login_hash(
        &account,
        req.auth_key.as_deref(),
        req.new_login_password.as_deref(),
    )
    .await?;

    let mut tx = pool.begin().await?;
    let used = sqlx::query(
        "DELETE FROM e2ee_recovery_challenges WHERE id = ? AND verified_at IS NOT NULL",
    )
    .bind(&req.challenge_id)
    .execute(&mut *tx)
    .await?;
    if used.rows_affected() != 1 {
        return Err(AppError::BadPassphrase);
    }
    // The recovery key that signed the challenge must still be the
    // account's: replacing or removing it after `open` ends this recovery.
    let still_there: Option<i64> = sqlx::query_scalar(
        "SELECT 1 FROM e2ee_slots
         WHERE user_id = ? AND kind = 3 AND ark_version = ? AND recipient_id = ?",
    )
    .bind(&user_id)
    .bind(ch.ark_version)
    .bind(&ch.recovery_id)
    .fetch_optional(&mut *tx)
    .await?;
    if still_there.is_none() {
        return Err(AppError::BadPassphrase);
    }
    let done = sqlx::query(sqlx::AssertSqlSafe(format!(
        "UPDATE e2ee_accounts SET kdf_salt = ?, updated_at = {}
         WHERE user_id = ? AND ark_version = ?",
        super::NOW
    )))
    .bind(&new_salt)
    .bind(&user_id)
    .bind(ch.ark_version)
    .execute(&mut *tx)
    .await?;
    if done.rows_affected() != 1 {
        return Err(super::changed_meanwhile());
    }
    // The forgotten password's slot goes, whatever replaces it.
    sqlx::query("DELETE FROM e2ee_slots WHERE user_id = ? AND kind = 2")
        .bind(&user_id)
        .execute(&mut *tx)
        .await?;
    if let Some((record, signature)) = &slot {
        super::records::insert_slot(&mut tx, &user_id, record, signature).await?;
    }
    if let Some(hash) = &new_hash {
        sqlx::query(
            "UPDATE users SET password_hash = ?, updated_at = datetime('now') WHERE id = ?",
        )
        .bind(hash)
        .bind(&user_id)
        .execute(&mut *tx)
        .await?;
    }
    mark_used(&mut tx, &user_id).await?;
    // The same notice as a #118 recovery shows.
    sqlx::query(
        "INSERT INTO recovery_audit_log (id, target_type, target_id, target_user_id, recovered_by)
         VALUES (?, 'recovery_key', ?, ?, ?)",
    )
    .bind(Uuid::new_v4().to_string())
    .bind(&user_id)
    .bind(&user_id)
    .bind(&user_id)
    .execute(&mut *tx)
    .await?;
    events::record(&mut tx, &user_id, events::RECOVERED, None).await?;
    let signed_out = crate::services::sign_out::others_in(&mut tx, &user_id, None).await?;
    tx.commit().await?;
    tracing::warn!(user_id = %user_id, "E2EE account recovered with its recovery key");
    Ok(Finished {
        user_id,
        signed_out,
    })
}
