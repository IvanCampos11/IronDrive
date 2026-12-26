//! Public bundles and slot rows as the API sends and stores them, and their
//! checks. Everything is checked with `irondrive-crypto` (keyless `verify`
//! feature): the server rebuilds each signed record from the request with
//! *its own* idea of the account ID and ARK version, so a record signed for
//! another account or version doesn't verify.

use irondrive_crypto::encode::Id;
use irondrive_crypto::records::{PublicBundle, PublicKeys};
use irondrive_crypto::sign::VerifyingKey;
use irondrive_crypto::slots::{SlotKind, SlotRecord};
use serde::{Deserialize, Serialize};
use sqlx::SqliteConnection;

use super::{b64, check_created_at, invalid, malformed, parse_id, parse_opt_id, stored_id};
use crate::errors::AppError;

/// Length of `enc_private`: two wraps (kinds 7 and 8, §4.10).
pub const ENC_PRIVATE_LEN: usize = 152;

// ---------------------------------------------------------------------------
// Bundles (§4.2)
// ---------------------------------------------------------------------------

/// A public key bundle in a request.
#[derive(Debug, Clone, Deserialize)]
pub struct BundleIn {
    pub key_version: u32,
    pub sig_alg: u8,
    #[serde(with = "b64")]
    pub sig_pub: Vec<u8>,
    pub kem_id: u16,
    #[serde(with = "b64")]
    pub kem_pub: Vec<u8>,
    /// Unix seconds, as signed.
    pub created_at: u64,
    /// By the bundle's own signing key.
    #[serde(with = "b64")]
    pub signature: Vec<u8>,
    /// By the previous key version's signing key (rotation only).
    #[serde(default, with = "b64::opt")]
    pub continuity_signature: Option<Vec<u8>>,
}

impl BundleIn {
    /// Parse the keys and check the self-signature, for `user_id`.
    pub fn check(&self, user_id: &Id) -> Result<PublicBundle, AppError> {
        let keys = PublicKeys::from_parts(self.sig_alg, &self.sig_pub, self.kem_id, &self.kem_pub)
            .map_err(|e| invalid("bundle", e))?;
        check_created_at("bundle.created_at", self.created_at)?;
        let bundle = PublicBundle {
            user_id: *user_id,
            key_version: self.key_version,
            keys,
            created_at: self.created_at,
        };
        bundle
            .verify(&self.signature)
            .map_err(|e| invalid("bundle.signature", e))?;
        Ok(bundle)
    }
}

/// A stored bundle.
#[derive(Debug, Clone, sqlx::FromRow)]
pub struct BundleRow {
    pub key_version: i64,
    pub sig_alg: i64,
    pub sig_pub: Vec<u8>,
    pub kem_id: i64,
    pub kem_pub: Vec<u8>,
    pub created_at: i64,
    pub signature: Vec<u8>,
    pub continuity_sig: Option<Vec<u8>>,
    pub ark_version: i64,
    pub enc_private: Vec<u8>,
}

impl BundleRow {
    /// The signing key of this bundle, which signs the account's slots and
    /// certificates.
    pub fn signing_key(&self) -> Result<VerifyingKey, AppError> {
        let alg = u8::try_from(self.sig_alg).map_err(|_| bad_row("sig_alg"))?;
        VerifyingKey::from_bytes(alg, &self.sig_pub).map_err(|_| bad_row("sig_pub"))
    }

    pub fn public(&self, user_id: &str) -> BundleOut {
        BundleOut {
            user_id: user_id.to_string(),
            key_version: self.key_version,
            sig_alg: self.sig_alg,
            sig_pub: self.sig_pub.clone(),
            kem_id: self.kem_id,
            kem_pub: self.kem_pub.clone(),
            created_at: self.created_at,
            signature: self.signature.clone(),
            continuity_signature: self.continuity_sig.clone(),
        }
    }
}

fn bad_row(what: &str) -> AppError {
    AppError::Internal(format!("Stored E2EE bundle has a bad {what}"))
}

/// A bundle as anyone signed in may read it (`GET /api/v1/users/<id>/keys`).
#[derive(Debug, Clone, Serialize)]
pub struct BundleOut {
    pub user_id: String,
    pub key_version: i64,
    pub sig_alg: i64,
    #[serde(with = "b64")]
    pub sig_pub: Vec<u8>,
    pub kem_id: i64,
    #[serde(with = "b64")]
    pub kem_pub: Vec<u8>,
    pub created_at: i64,
    #[serde(with = "b64")]
    pub signature: Vec<u8>,
    #[serde(with = "b64::opt")]
    pub continuity_signature: Option<Vec<u8>>,
}

const BUNDLE_COLUMNS: &str = "key_version, sig_alg, sig_pub, kem_id, kem_pub, created_at, \
     signature, continuity_sig, ark_version, enc_private";

pub async fn bundle<'c, E>(db: E, user_id: &str, key_version: i64) -> Result<BundleRow, AppError>
where
    E: sqlx::Executor<'c, Database = sqlx::Sqlite>,
{
    sqlx::query_as::<_, BundleRow>(sqlx::AssertSqlSafe(format!(
        "SELECT {BUNDLE_COLUMNS} FROM e2ee_bundles WHERE user_id = ? AND key_version = ?"
    )))
    .bind(user_id)
    .bind(key_version)
    .fetch_optional(db)
    .await?
    .ok_or_else(|| AppError::Internal("E2EE account without its bundle".into()))
}

pub async fn bundles<'c, E>(db: E, user_id: &str) -> Result<Vec<BundleRow>, AppError>
where
    E: sqlx::Executor<'c, Database = sqlx::Sqlite>,
{
    Ok(sqlx::query_as::<_, BundleRow>(sqlx::AssertSqlSafe(format!(
        "SELECT {BUNDLE_COLUMNS} FROM e2ee_bundles WHERE user_id = ? ORDER BY key_version"
    )))
    .bind(user_id)
    .fetch_all(db)
    .await?)
}

pub async fn insert_bundle(
    conn: &mut SqliteConnection,
    user_id: &str,
    input: &BundleIn,
    ark_version: u32,
    enc_private: &[u8],
) -> Result<(), AppError> {
    if enc_private.len() != ENC_PRIVATE_LEN {
        return Err(malformed("enc_private"));
    }
    sqlx::query(
        "INSERT INTO e2ee_bundles (user_id, key_version, sig_alg, sig_pub, kem_id, kem_pub,
             created_at, signature, continuity_sig, ark_version, enc_private)
         VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
    )
    .bind(user_id)
    .bind(i64::from(input.key_version))
    .bind(i64::from(input.sig_alg))
    .bind(&input.sig_pub)
    .bind(i64::from(input.kem_id))
    .bind(&input.kem_pub)
    .bind(i64::try_from(input.created_at).map_err(|_| malformed("bundle.created_at"))?)
    .bind(&input.signature)
    .bind(&input.continuity_signature)
    .bind(i64::from(ark_version))
    .bind(enc_private)
    .execute(&mut *conn)
    .await?;
    Ok(())
}

// ---------------------------------------------------------------------------
// Slots (§4.1)
// ---------------------------------------------------------------------------

/// A slot row in a request. `kind`: 1 device, 2 password, 3 recovery
/// (contacts and organisation come with later slices). IDs are hyphenated
/// UUIDs; `recipient_id` and `created_by_device` may be `null` (nil).
#[derive(Debug, Clone, Deserialize)]
pub struct SlotIn {
    pub slot_id: String,
    pub kind: u8,
    pub ark_version: u32,
    #[serde(default)]
    pub recipient_id: Option<String>,
    #[serde(default)]
    pub recipient_key_version: u32,
    #[serde(default)]
    pub kem_id: u16,
    #[serde(with = "b64")]
    pub sealed_ark: Vec<u8>,
    #[serde(default)]
    pub created_by_device: Option<String>,
    /// By the account's signing key, over the slot row (§4.10).
    #[serde(with = "b64")]
    pub signature: Vec<u8>,
}

impl SlotIn {
    /// Rebuild the signed row for `user_id` and check its shape, its ARK
    /// version and its signature by `account`.
    pub fn check(
        &self,
        user_id: &Id,
        ark_version: u32,
        account: &VerifyingKey,
    ) -> Result<SlotRecord, AppError> {
        let kind = SlotKind::from_u8(self.kind).map_err(|e| invalid("slot.kind", e))?;
        let record = SlotRecord {
            slot_id: parse_id("slot.slot_id", &self.slot_id)?,
            user_id: *user_id,
            kind,
            ark_version: self.ark_version,
            recipient_id: parse_opt_id("slot.recipient_id", self.recipient_id.as_deref())?,
            recipient_key_version: self.recipient_key_version,
            kem_id: self.kem_id,
            sealed_ark: self.sealed_ark.clone(),
            created_by_device: parse_opt_id(
                "slot.created_by_device",
                self.created_by_device.as_deref(),
            )?,
        };
        if record.slot_id.is_nil() {
            return Err(malformed("slot.slot_id"));
        }
        if self.ark_version != ark_version {
            return Err(super::changed_meanwhile());
        }
        record
            .verify(account, &self.signature)
            .map_err(|e| invalid("slot", e))?;
        Ok(record)
    }
}

/// A stored slot.
#[derive(Debug, Clone, Serialize, sqlx::FromRow)]
pub struct SlotRow {
    pub slot_id: String,
    pub kind: i64,
    pub ark_version: i64,
    pub recipient_id: String,
    pub recipient_key_version: i64,
    pub kem_id: i64,
    #[serde(with = "b64")]
    pub sealed_ark: Vec<u8>,
    pub created_by_device: String,
    #[serde(with = "b64")]
    pub signature: Vec<u8>,
    pub created_at: String,
}

const SLOT_COLUMNS: &str = "slot_id, kind, ark_version, recipient_id, recipient_key_version, \
     kem_id, sealed_ark, created_by_device, signature, created_at";

pub async fn slots<'c, E>(db: E, user_id: &str) -> Result<Vec<SlotRow>, AppError>
where
    E: sqlx::Executor<'c, Database = sqlx::Sqlite>,
{
    Ok(sqlx::query_as::<_, SlotRow>(sqlx::AssertSqlSafe(format!(
        "SELECT {SLOT_COLUMNS} FROM e2ee_slots WHERE user_id = ? ORDER BY kind, created_at"
    )))
    .bind(user_id)
    .fetch_all(db)
    .await?)
}

pub async fn slot<'c, E>(db: E, user_id: &str, slot_id: &str) -> Result<Option<SlotRow>, AppError>
where
    E: sqlx::Executor<'c, Database = sqlx::Sqlite>,
{
    Ok(sqlx::query_as::<_, SlotRow>(sqlx::AssertSqlSafe(format!(
        "SELECT {SLOT_COLUMNS} FROM e2ee_slots WHERE user_id = ? AND slot_id = ?"
    )))
    .bind(user_id)
    .bind(slot_id)
    .fetch_optional(db)
    .await?)
}

/// Store a checked slot row. A slot ID that's taken is a conflict.
pub async fn insert_slot(
    conn: &mut SqliteConnection,
    user_id: &str,
    record: &SlotRecord,
    signature: &[u8],
) -> Result<(), AppError> {
    let done = sqlx::query(
        "INSERT INTO e2ee_slots (slot_id, user_id, kind, ark_version, recipient_id,
             recipient_key_version, kem_id, sealed_ark, created_by_device, signature)
         VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
         ON CONFLICT DO NOTHING",
    )
    .bind(record.slot_id.to_hyphenated())
    .bind(user_id)
    .bind(i64::from(record.kind as u8))
    .bind(i64::from(record.ark_version))
    .bind(record.recipient_id.to_hyphenated())
    .bind(i64::from(record.recipient_key_version))
    .bind(i64::from(record.kem_id))
    .bind(&record.sealed_ark)
    .bind(record.created_by_device.to_hyphenated())
    .bind(signature)
    .execute(&mut *conn)
    .await?;
    if done.rows_affected() != 1 {
        return Err(AppError::Conflict(
            "A slot like this already exists. Reload and try again.".into(),
        ));
    }
    Ok(())
}

/// The account's user ID as the crate's [`Id`].
pub fn user_id(user_id: &str) -> Result<Id, AppError> {
    stored_id(user_id)
}
