//! "Remove and secure my account" (e2ee.md §10.4).
//!
//! For a stolen device: a new ARK and a new key bundle with a continuity
//! signature from the old key. The client seals the new ARK to every slot
//! that stays (devices, the recovery key), which needs no secrets because
//! they're all public-key seals, and makes a new password slot if the user
//! typed the password. Every bundle's private seeds are wrapped again under
//! the new ARK, so whatever was sealed to older keys stays readable. One
//! transaction swaps it all in, with a compare-and-swap on the ARK and key
//! versions, and revokes the stolen device. Which slots must be sealed again
//! is checked once more inside that transaction, after the compare-and-swap
//! took the write lock: a device approved or a recovery key changed while
//! the request was being checked makes it `409`, instead of being dropped.
//!
//! The E2EE library's root keys are wrapped under the ARK, so every epoch of
//! them is wrapped again under the new ARK in the same transaction
//! (`library_keys`). Spaces the user can read would be marked
//! `rotation_pending` here; there are no E2EE spaces before slice 5, and the
//! library gets a new epoch then too.

use std::collections::HashSet;

use irondrive_crypto::records::verify_key_continuity;
use irondrive_crypto::slots::{SlotKind, SlotRecord};
use serde::Deserialize;

use super::account::{self, AccountRow};
use super::library;
use super::records::{self, BundleIn, SlotIn, ENC_PRIVATE_LEN};
use super::slots::{self, KIND_DEVICE, KIND_RECOVERY};
use super::{b64, changed_meanwhile, events, invalid, last_slot, malformed};
use crate::db::DbPool;
use crate::errors::AppError;
use crate::services::auth_service;

#[derive(Debug, Clone, Deserialize)]
pub struct Expected {
    pub ark_version: u32,
    pub key_version: u32,
}

/// One bundle's seeds under the new ARK.
#[derive(Debug, Clone, Deserialize)]
pub struct EncPrivateIn {
    pub key_version: u32,
    #[serde(with = "b64")]
    pub data: Vec<u8>,
}

#[derive(Clone, Deserialize)]
pub struct RotateRequest {
    pub password: String,
    pub expected: Expected,
    /// Key version `expected.key_version + 1`, with `continuity_signature`.
    pub bundle: BundleIn,
    /// Every key version, the new one included.
    pub enc_private: Vec<EncPrivateIn>,
    /// The new ARK version's slots: one per device and recovery key that
    /// stays, and a password slot if wanted.
    pub slots: Vec<SlotIn>,
    /// The device to remove (revoked in the same transaction).
    #[serde(default)]
    pub remove_device: Option<String>,
    /// Every epoch of the E2EE library's root key, wrapped under the new
    /// ARK (base64 chain records; empty without a library).
    #[serde(default)]
    pub library_keys: Vec<String>,
}

/// Slots of the old ARK that must be sealed again: `(kind, recipient)`.
async fn expected_recipients<'c, E>(
    db: E,
    account: &AccountRow,
    removed: Option<&str>,
) -> Result<HashSet<(i64, String)>, AppError>
where
    E: sqlx::Executor<'c, Database = sqlx::Sqlite>,
{
    Ok(records::slots(db, &account.user_id)
        .await?
        .into_iter()
        .filter(|s| s.ark_version == account.ark_version)
        .filter(|s| s.kind == KIND_DEVICE || s.kind == KIND_RECOVERY)
        .filter(|s| !(s.kind == KIND_DEVICE && Some(s.recipient_id.as_str()) == removed))
        .map(|s| (s.kind, s.recipient_id))
        .collect())
}

/// A rotation that passed its checks, for [`apply`].
pub struct Checked {
    account: AccountRow,
    new_ark: u32,
    new_kv: u32,
    new_slots: Vec<(SlotRecord, Vec<u8>)>,
    /// The device and recovery slots the request seals again.
    resealed: HashSet<(i64, String)>,
    /// The library's root keys under the new ARK.
    library: Option<library::Rewrapped>,
}

pub async fn rotate(pool: &DbPool, user_id: &str, req: &RotateRequest) -> Result<(), AppError> {
    let checked = check(pool, user_id, req).await?;
    apply(pool, user_id, req, checked).await
}

/// Everything that can be checked before the transaction.
pub async fn check(pool: &DbPool, user_id: &str, req: &RotateRequest) -> Result<Checked, AppError> {
    let account = account::find(pool, user_id)
        .await?
        .ok_or_else(super::not_set_up)?;
    auth_service::verify_user_password(pool, user_id, &req.password).await?;
    let (old_ark, old_kv) = (
        account.ark_version_u32()?,
        u32::try_from(account.key_version).unwrap_or(0),
    );
    if req.expected.ark_version != old_ark || req.expected.key_version != old_kv {
        return Err(changed_meanwhile());
    }
    let (new_ark, new_kv) = (old_ark + 1, old_kv + 1);
    let uid = records::user_id(user_id)?;

    // The new bundle, and the old key vouching for it.
    if req.bundle.key_version != new_kv {
        return Err(malformed("bundle.key_version"));
    }
    let bundle = req.bundle.check(&uid)?;
    let old = records::bundle(pool, user_id, account.key_version).await?;
    let continuity = req
        .bundle
        .continuity_signature
        .as_deref()
        .ok_or_else(|| malformed("bundle.continuity_signature"))?;
    verify_key_continuity(&old.signing_key()?, old_kv, &bundle, continuity)
        .map_err(|e| invalid("bundle.continuity_signature", e))?;

    // Every bundle's seeds again, under the new ARK.
    let versions: HashSet<u32> = req.enc_private.iter().map(|e| e.key_version).collect();
    if versions.len() != req.enc_private.len()
        || versions != (1..=new_kv).collect::<HashSet<u32>>()
        || req
            .enc_private
            .iter()
            .any(|e| e.data.len() != ENC_PRIVATE_LEN)
    {
        return Err(malformed("enc_private"));
    }

    // One new slot per slot that stays, signed by the new key.
    if let Some(d) = &req.remove_device {
        sqlx::query_scalar::<_, i64>("SELECT 1 FROM devices WHERE id = ? AND user_id = ?")
            .bind(d)
            .bind(user_id)
            .fetch_optional(pool)
            .await?
            .ok_or(AppError::NotFound)?;
    }
    let mut wanted = expected_recipients(pool, &account, req.remove_device.as_deref()).await?;
    let resealed = wanted.clone();
    let mut new_slots: Vec<(SlotRecord, Vec<u8>)> = Vec::new();
    let mut password = false;
    for s in &req.slots {
        let record = s.check(&uid, new_ark, &bundle.keys.sig)?;
        match record.kind {
            SlotKind::Password if !password => password = true,
            SlotKind::Device | SlotKind::Recovery => {
                let key = (
                    i64::from(record.kind as u8),
                    record.recipient_id.to_hyphenated(),
                );
                if !wanted.remove(&key) {
                    return Err(malformed("slots"));
                }
            }
            _ => return Err(malformed("slots")),
        }
        new_slots.push((record, s.signature.clone()));
    }
    if !wanted.is_empty() {
        // Something was added since the client looked.
        return Err(changed_meanwhile());
    }
    if new_slots.is_empty() {
        return Err(last_slot());
    }
    // The library's root keys must come along, or nothing could open it.
    let wrapped: Vec<Vec<u8>> = req
        .library_keys
        .iter()
        .map(|t| b64::decode(t).ok_or_else(|| malformed("library_keys")))
        .collect::<Result<_, _>>()?;
    let library = library::check_rewraps(pool, user_id, new_ark, &wrapped).await?;
    Ok(Checked {
        account,
        new_ark,
        new_kv,
        new_slots,
        resealed,
        library,
    })
}

/// The transaction: the compare-and-swap, the same check of what's sealed
/// again under the write lock, and the swap.
pub async fn apply(
    pool: &DbPool,
    user_id: &str,
    req: &RotateRequest,
    checked: Checked,
) -> Result<(), AppError> {
    let Checked {
        account,
        new_ark,
        new_kv,
        new_slots,
        resealed,
        library,
    } = checked;
    let (old_ark, old_kv) = (new_ark - 1, new_kv - 1);
    let mut tx = pool.begin().await?;
    let done = sqlx::query(sqlx::AssertSqlSafe(format!(
        "UPDATE e2ee_accounts SET ark_version = ?, key_version = ?, updated_at = {}
         WHERE user_id = ? AND ark_version = ? AND key_version = ?",
        super::NOW
    )))
    .bind(i64::from(new_ark))
    .bind(i64::from(new_kv))
    .bind(user_id)
    .bind(i64::from(old_ark))
    .bind(i64::from(old_kv))
    .execute(&mut *tx)
    .await?;
    if done.rows_affected() != 1 {
        return Err(changed_meanwhile());
    }
    if expected_recipients(&mut *tx, &account, req.remove_device.as_deref()).await? != resealed {
        return Err(changed_meanwhile());
    }
    library::apply_rewraps(&mut tx, user_id, new_ark, library.as_ref()).await?;
    for e in &req.enc_private {
        if e.key_version == new_kv {
            records::insert_bundle(&mut tx, user_id, &req.bundle, new_ark, &e.data).await?;
            continue;
        }
        let rewrapped = sqlx::query(
            "UPDATE e2ee_bundles SET enc_private = ?, ark_version = ?
             WHERE user_id = ? AND key_version = ?",
        )
        .bind(&e.data)
        .bind(i64::from(new_ark))
        .bind(user_id)
        .bind(i64::from(e.key_version))
        .execute(&mut *tx)
        .await?;
        if rewrapped.rows_affected() != 1 {
            return Err(changed_meanwhile());
        }
    }
    sqlx::query("DELETE FROM e2ee_slots WHERE user_id = ? AND ark_version = ?")
        .bind(user_id)
        .bind(i64::from(old_ark))
        .execute(&mut *tx)
        .await?;
    for (record, signature) in &new_slots {
        records::insert_slot(&mut tx, user_id, record, signature).await?;
        if record.kind == SlotKind::Recovery {
            sqlx::query(
                "UPDATE recovery_keys SET wrapped_key = ?
                 WHERE owner_type = 'e2ee_account' AND owner_id = ?",
            )
            .bind(&record.sealed_ark)
            .bind(user_id)
            .execute(&mut *tx)
            .await?;
        }
    }
    if let Some(device) = &req.remove_device {
        if !crate::services::devices::revoke_in(&mut tx, user_id, device).await? {
            return Err(AppError::NotFound);
        }
    }
    if account.no_recovery_at.is_none()
        && !slots::has_recovery_path(&mut tx, user_id, i64::from(new_ark)).await?
    {
        sqlx::query("UPDATE e2ee_accounts SET recovery_needed = 1 WHERE user_id = ?")
            .bind(user_id)
            .execute(&mut *tx)
            .await?;
    }
    events::record(
        &mut tx,
        user_id,
        events::ACCOUNT_SECURED,
        req.remove_device.as_deref(),
    )
    .await?;
    tx.commit().await?;
    tracing::warn!(
        user_id,
        ark_version = new_ark,
        "E2EE account secured: new ARK and keys"
    );
    Ok(())
}
