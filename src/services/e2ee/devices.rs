//! E2EE devices (e2ee.md §7.5, §10.4, §11.2).
//!
//! A device gets its keys, its certificate and its slot in one step,
//! *approve*: either from another of the account's clients after pairing
//! (`pairing.rs`), or by the device itself after it opened the ARK with the
//! password or the recovery key (§11.2 step 4). Both prove access to the
//! ARK the same way: the certificate and the slot are signed by the
//! account's current key, which only a client that opened `enc_private` has.
//!
//! Revoking a device deletes its token, keys and slot in one transaction
//! (`forget_in`, called by every path that removes devices). If that leaves
//! the account without a recovery path, it's flagged and clients ask for a
//! new one; if it would leave no slot at all, it's refused.

use irondrive_crypto::encode::Id;
use irondrive_crypto::records::{DeviceCertificate, PublicKeys};
use irondrive_crypto::sign::VerifyingKey;
use irondrive_crypto::slots::{SlotKind, SlotRecord};
use serde::{Deserialize, Serialize};
use sqlx::SqliteConnection;

use super::account;
use super::records::{self, SlotIn};
use super::{
    b64, changed_meanwhile, check_created_at, events, invalid, last_slot, malformed, slots,
};
use crate::db::DbPool;
use crate::errors::AppError;

/// The desktop app: counts towards a recovery path.
pub const KIND_APP: &str = "app";
/// A remembered browser (§12.2.3): doesn't.
pub const KIND_BROWSER: &str = "browser";

pub fn valid_kind(kind: &str) -> Result<&'static str, AppError> {
    match kind {
        KIND_APP => Ok(KIND_APP),
        KIND_BROWSER => Ok(KIND_BROWSER),
        _ => Err(malformed("kind")),
    }
}

/// A device's public keys in a request.
#[derive(Debug, Clone, Deserialize)]
pub struct KeysIn {
    pub sig_alg: u8,
    #[serde(with = "b64")]
    pub sig_pub: Vec<u8>,
    pub kem_id: u16,
    #[serde(with = "b64")]
    pub kem_pub: Vec<u8>,
}

impl KeysIn {
    pub fn check(&self) -> Result<PublicKeys, AppError> {
        PublicKeys::from_parts(self.sig_alg, &self.sig_pub, self.kem_id, &self.kem_pub)
            .map_err(|e| invalid("keys", e))
    }
}

/// The certificate's time and the account key's signature over it (§4.10).
/// The rest of the record is the device's ID, keys and name, which the
/// server already has.
#[derive(Debug, Clone, Deserialize)]
pub struct CertificateIn {
    pub created_at: u64,
    #[serde(with = "b64")]
    pub signature: Vec<u8>,
}

/// A device's keys and certificate as the account's clients read them.
#[derive(Debug, Clone, Serialize, sqlx::FromRow)]
pub struct DeviceKeysOut {
    pub device_id: String,
    pub kind: String,
    pub sig_alg: i64,
    #[serde(with = "b64")]
    pub sig_pub: Vec<u8>,
    pub kem_id: i64,
    #[serde(with = "b64")]
    pub kem_pub: Vec<u8>,
    /// The name in the certificate (renaming the device doesn't change it).
    pub cert_name: String,
    pub cert_created_at: i64,
    /// The account bundle whose key signed the certificate.
    pub cert_key_version: i64,
    #[serde(with = "b64")]
    pub cert_signature: Vec<u8>,
    pub created_at: String,
}

pub async fn list<'c, E>(db: E, user_id: &str) -> Result<Vec<DeviceKeysOut>, AppError>
where
    E: sqlx::Executor<'c, Database = sqlx::Sqlite>,
{
    Ok(sqlx::query_as::<_, DeviceKeysOut>(
        "SELECT device_id, kind, sig_alg, sig_pub, kem_id, kem_pub, cert_name, cert_created_at,
                cert_key_version, cert_signature, created_at
         FROM device_keys WHERE user_id = ? ORDER BY created_at",
    )
    .bind(user_id)
    .fetch_all(db)
    .await?)
}

/// A device setting up E2EE for its account adds itself (the desktop app's
/// first run, §12.3.9).
#[derive(Debug, Clone, Deserialize)]
pub struct DeviceIn {
    pub kind: String,
    pub keys: KeysIn,
    pub certificate: CertificateIn,
    pub slot: SlotIn,
}

/// What signs a device's certificate and slot: the account's current key.
pub struct Signer<'a> {
    pub user_id: Id,
    pub ark_version: u32,
    pub key: &'a VerifyingKey,
    pub key_version: i64,
}

/// A device's keys, certificate and slot, checked.
pub struct CheckedDevice {
    pub kind: &'static str,
    pub keys: PublicKeys,
    pub name: String,
    pub cert_created_at: u64,
    pub cert_signature: Vec<u8>,
    pub cert_key_version: i64,
    pub slot: SlotRecord,
    pub slot_signature: Vec<u8>,
}

/// Check the certificate and the slot of `device_id` against the account's
/// current key.
pub fn check_device(
    signer: &Signer<'_>,
    device_id: &str,
    name: &str,
    kind: &'static str,
    keys: PublicKeys,
    cert: &CertificateIn,
    slot: &SlotIn,
) -> Result<CheckedDevice, AppError> {
    let did: Id = super::stored_id(device_id)?;
    check_created_at("certificate.created_at", cert.created_at)?;
    DeviceCertificate {
        user_id: signer.user_id,
        device_id: did,
        keys: keys.clone(),
        name: name.to_string(),
        created_at: cert.created_at,
    }
    .verify(signer.key, &cert.signature)
    .map_err(|e| invalid("certificate", e))?;
    let record = slot.check(&signer.user_id, signer.ark_version, signer.key)?;
    if record.kind != SlotKind::Device || record.recipient_id != did {
        return Err(malformed("slot.recipient_id"));
    }
    Ok(CheckedDevice {
        kind,
        keys,
        name: name.to_string(),
        cert_created_at: cert.created_at,
        cert_signature: cert.signature.clone(),
        cert_key_version: signer.key_version,
        slot: record,
        slot_signature: slot.signature.clone(),
    })
}

/// Store a checked device's keys and slot, and tell the account's other
/// devices (security log).
pub async fn store_in(
    conn: &mut SqliteConnection,
    user_id: &str,
    device_id: &str,
    d: &CheckedDevice,
) -> Result<(), AppError> {
    let done = sqlx::query(
        "INSERT INTO device_keys (device_id, user_id, kind, sig_alg, sig_pub, kem_id, kem_pub,
             cert_name, cert_created_at, cert_key_version, cert_signature)
         VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
         ON CONFLICT DO NOTHING",
    )
    .bind(device_id)
    .bind(user_id)
    .bind(d.kind)
    .bind(i64::from(d.keys.sig.sig_alg()))
    .bind(d.keys.sig.to_bytes().to_vec())
    .bind(i64::from(d.keys.kem.kem_id()))
    .bind(d.keys.kem.to_bytes())
    .bind(&d.name)
    .bind(i64::try_from(d.cert_created_at).map_err(|_| malformed("certificate.created_at"))?)
    .bind(d.cert_key_version)
    .bind(&d.cert_signature)
    .execute(&mut *conn)
    .await?;
    if done.rows_affected() != 1 {
        return Err(AppError::Conflict("This device already has keys.".into()));
    }
    records::insert_slot(conn, user_id, &d.slot, &d.slot_signature).await?;
    let ark_version = i64::from(d.slot.ark_version);
    if slots::has_recovery_path(conn, user_id, ark_version).await? {
        sqlx::query("UPDATE e2ee_accounts SET recovery_needed = 0 WHERE user_id = ?")
            .bind(user_id)
            .execute(&mut *conn)
            .await?;
    }
    events::record(conn, user_id, events::DEVICE_ADDED, Some(device_id)).await?;
    Ok(())
}

/// Devices `device_ids` of `user_id` are being removed in this transaction:
/// drop their slots (their keys go with the `devices` rows). Refused if no
/// slot would be left; flags the account if no recovery path would be.
pub async fn forget_in(
    conn: &mut SqliteConnection,
    user_id: &str,
    device_ids: &[String],
) -> Result<(), AppError> {
    let Some(account) = account::find(&mut *conn, user_id).await? else {
        return Ok(());
    };
    let mut removed = 0;
    for device_id in device_ids {
        let gone = sqlx::query(
            "DELETE FROM e2ee_slots WHERE user_id = ? AND kind = 1 AND recipient_id = ?",
        )
        .bind(user_id)
        .bind(device_id)
        .execute(&mut *conn)
        .await?
        .rows_affected();
        let had_keys: Option<i64> =
            sqlx::query_scalar("SELECT 1 FROM device_keys WHERE device_id = ? AND user_id = ?")
                .bind(device_id)
                .bind(user_id)
                .fetch_optional(&mut *conn)
                .await?;
        if gone > 0 || had_keys.is_some() {
            removed += 1;
            events::record(conn, user_id, events::DEVICE_REMOVED, Some(device_id)).await?;
        }
    }
    if removed == 0 {
        return Ok(());
    }
    if slots::count(conn, user_id, account.ark_version, None).await? == 0 {
        return Err(last_slot());
    }
    if account.no_recovery_at.is_none()
        && !slots::has_recovery_path(conn, user_id, account.ark_version).await?
    {
        sqlx::query("UPDATE e2ee_accounts SET recovery_needed = 1 WHERE user_id = ?")
            .bind(user_id)
            .execute(&mut *conn)
            .await?;
    }
    Ok(())
}

/// [`forget_in`] for every device of `user_id` except the one whose token
/// hashes to `keep`.
pub async fn forget_all_in(
    conn: &mut SqliteConnection,
    user_id: &str,
    keep: Option<&str>,
) -> Result<(), AppError> {
    let ids: Vec<String> =
        sqlx::query_scalar("SELECT id FROM devices WHERE user_id = ? AND token_hash IS NOT ?")
            .bind(user_id)
            .bind(keep)
            .fetch_all(&mut *conn)
            .await?;
    forget_in(conn, user_id, &ids).await
}

/// Who approves a device.
pub enum Approver<'a> {
    /// The device itself, after opening the ARK with the password or the
    /// recovery key.
    Itself,
    /// Another client of the account, through pairing; `token_hash` is the
    /// token it posted the nonce with.
    Paired { token_hash: &'a str },
}

#[derive(Debug, Clone, Deserialize)]
pub struct ApproveRequest {
    /// With pairing.
    #[serde(default)]
    pub pairing_id: Option<String>,
    /// Without pairing (the device itself): its keys and kind.
    #[serde(default)]
    pub keys: Option<KeysIn>,
    #[serde(default)]
    pub kind: Option<String>,
    pub certificate: CertificateIn,
    /// The ARK sealed to the device (kind 1, `recipient_id` = the device).
    pub slot: SlotIn,
}

#[derive(sqlx::FromRow)]
struct Revealed {
    kind: String,
    sig_alg: i64,
    sig_pub: Vec<u8>,
    kem_id: i64,
    kem_pub: Vec<u8>,
}

/// Approve `device_id`: store its keys, certificate and slot, and make its
/// token a full one.
pub async fn approve(
    pool: &DbPool,
    user_id: &str,
    device_id: &str,
    approver: Approver<'_>,
    req: &ApproveRequest,
) -> Result<(), AppError> {
    let account = account::find(pool, user_id)
        .await?
        .ok_or_else(super::not_set_up)?;
    let (name,): (String,) =
        sqlx::query_as("SELECT name FROM devices WHERE id = ? AND user_id = ?")
            .bind(device_id)
            .bind(user_id)
            .fetch_optional(pool)
            .await?
            .ok_or(AppError::NotFound)?;
    let (keys, kind) = match approver {
        Approver::Itself => {
            if req.pairing_id.is_some() {
                return Err(malformed("pairing_id"));
            }
            let keys = req
                .keys
                .as_ref()
                .ok_or_else(|| malformed("keys"))?
                .check()?;
            (keys, valid_kind(req.kind.as_deref().unwrap_or(""))?)
        }
        Approver::Paired { token_hash } => {
            if req.keys.is_some() || req.kind.is_some() {
                return Err(malformed("keys"));
            }
            let pairing = req
                .pairing_id
                .as_deref()
                .ok_or_else(|| malformed("pairing_id"))?;
            let p = sqlx::query_as::<_, Revealed>(sqlx::AssertSqlSafe(format!(
                "SELECT kind, sig_alg, sig_pub, kem_id, kem_pub FROM device_pairings
                 WHERE id = ? AND device_id = ? AND user_id = ? AND state = 'revealed'
                   AND approver_token = ? AND expires_at > {}",
                super::NOW
            )))
            .bind(pairing)
            .bind(device_id)
            .bind(user_id)
            .bind(token_hash)
            .fetch_optional(pool)
            .await?
            .ok_or_else(|| {
                AppError::Conflict(
                    "This pairing isn't ready to approve from here. Start again.".into(),
                )
            })?;
            let keys = PublicKeys::from_parts(
                u8::try_from(p.sig_alg).map_err(|_| malformed("keys"))?,
                &p.sig_pub,
                u16::try_from(p.kem_id).map_err(|_| malformed("keys"))?,
                &p.kem_pub,
            )
            .map_err(|e| invalid("keys", e))?;
            (keys, valid_kind(&p.kind)?)
        }
    };
    let bundle = records::bundle(pool, user_id, account.key_version).await?;
    let key = bundle.signing_key()?;
    let signer = Signer {
        user_id: records::user_id(user_id)?,
        ark_version: account.ark_version_u32()?,
        key: &key,
        key_version: account.key_version,
    };
    let checked = check_device(
        &signer,
        device_id,
        &name,
        kind,
        keys,
        &req.certificate,
        &req.slot,
    )?;

    let mut tx = pool.begin().await?;
    let current: Option<i64> =
        sqlx::query_scalar("SELECT ark_version FROM e2ee_accounts WHERE user_id = ?")
            .bind(user_id)
            .fetch_optional(&mut *tx)
            .await?;
    if current != Some(account.ark_version) {
        return Err(changed_meanwhile());
    }
    let upgraded = sqlx::query(
        "UPDATE devices SET state = 'active' WHERE id = ? AND user_id = ? AND name = ?",
    )
    .bind(device_id)
    .bind(user_id)
    .bind(&name)
    .execute(&mut *tx)
    .await?;
    if upgraded.rows_affected() != 1 {
        return Err(changed_meanwhile());
    }
    store_in(&mut tx, user_id, device_id, &checked).await?;
    sqlx::query("DELETE FROM device_pairings WHERE device_id = ?")
        .bind(device_id)
        .execute(&mut *tx)
        .await?;
    tx.commit().await?;
    tracing::info!(user_id, device_id, "E2EE device approved");
    Ok(())
}
