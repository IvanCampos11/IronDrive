//! Keyring objects (e2ee.md §14).
//!
//! Whenever an account's key rows change (bundles, slots, device
//! certificates, the recovery key's public parts, the library's root keys),
//! the server writes an immutable `keyring/<user>/<seq>` object to the blob
//! store with a copy of them. None of it is secret: private keys are
//! wrapped under the ARK, the ARK is sealed or wrapped in slots. With these
//! objects, a blob store whose database is lost, plus the recovery key or a
//! device, is still enough to open the files: blob headers carry their key
//! chains, the keyring has the root key and the slots.
//!
//! A refresh compares a digest of the rows with the newest object and only
//! writes when they differ, so it can run after every key change and from a
//! periodic sweep (which catches changes made while the store was
//! unreachable, or by code paths that don't call it). The newest
//! [`KEEP`] objects are kept; older ones are released to garbage
//! collection. Each new object also puts a `keys` item in the account's
//! change feed.

use serde_json::{json, Value};
use sha2::{Digest, Sha256};

use super::{account, b64, library, records};
use crate::db::DbPool;
use crate::errors::AppError;
use crate::services::blobs::{self, gc, BlobStore, Reader};
use crate::services::changes;

/// Keyring objects kept per account.
pub const KEEP: i64 = 10;

/// Numbers taken by objects the database doesn't know that one refresh
/// steps over before it gives up until the next sweep.
const MAX_SKIPPED: u32 = 16;

/// Change-feed target of an account's own keys.
pub const ACCOUNT_TARGET: &str = "e2ee_account";

#[derive(sqlx::FromRow)]
struct RecoveryRow {
    version: i64,
    salt: Vec<u8>,
    public_key: Option<Vec<u8>>,
    signing_public_key: Option<Vec<u8>>,
}

fn b(bytes: &[u8]) -> Value {
    Value::String(b64::encode(bytes))
}

/// The keyring content for `user_id`, `None` without E2EE.
pub async fn content(pool: &DbPool, user_id: &str) -> Result<Option<Vec<u8>>, AppError> {
    let Some(acc) = account::find(pool, user_id).await? else {
        return Ok(None);
    };
    let bundles: Vec<Value> = records::bundles(pool, user_id)
        .await?
        .iter()
        .map(|r| {
            json!({
                "key_version": r.key_version,
                "sig_alg": r.sig_alg,
                "sig_pub": b(&r.sig_pub),
                "kem_id": r.kem_id,
                "kem_pub": b(&r.kem_pub),
                "created_at": r.created_at,
                "signature": b(&r.signature),
                "continuity_signature": r.continuity_sig.as_deref().map(b),
                "ark_version": r.ark_version,
                "enc_private": b(&r.enc_private),
            })
        })
        .collect();
    let slots = serde_json::to_value(records::slots(pool, user_id).await?)
        .map_err(|e| AppError::Internal(format!("Keyring: {e}")))?;
    let devices = serde_json::to_value(super::devices::list(pool, user_id).await?)
        .map_err(|e| AppError::Internal(format!("Keyring: {e}")))?;
    let recovery = sqlx::query_as::<_, RecoveryRow>(
        "SELECT version, salt, public_key, signing_public_key FROM recovery_keys
         WHERE owner_type = 'e2ee_account' AND owner_id = ?",
    )
    .bind(user_id)
    .fetch_optional(pool)
    .await?
    .map(|r| {
        json!({
            "version": r.version,
            "salt": b(&r.salt),
            "public_key": r.public_key.as_deref().map(b),
            "signing_public_key": r.signing_public_key.as_deref().map(b),
        })
    });
    let lib = match library::find_for_user(pool, user_id).await? {
        Some(l) => {
            let keys: Vec<Value> = library::root_keys(pool, &l.id)
                .await?
                .iter()
                .map(|k| json!({ "epoch": k.epoch, "ark_version": k.ark_version, "record": b(&k.record) }))
                .collect();
            json!({ "id": l.id, "epoch": l.epoch, "root_keys": keys })
        }
        None => Value::Null,
    };
    let doc = json!({
        "format": "irondrive-keyring",
        "version": 1,
        "user_id": user_id,
        "account": {
            "login": acc.login,
            "kdf_version": acc.kdf_version,
            "kdf_salt": b(&acc.kdf_salt),
            "ark_version": acc.ark_version,
            "key_version": acc.key_version,
            "no_recovery_at": acc.no_recovery_at,
        },
        "bundles": bundles,
        "slots": slots,
        "devices": devices,
        "recovery_key": recovery,
        "library": lib,
    });
    serde_json::to_vec(&doc)
        .map(Some)
        .map_err(|e| AppError::Internal(format!("Keyring: {e}")))
}

/// Write a new keyring object for `user_id` if the rows changed since the
/// last one. Returns whether one was written.
pub async fn refresh(
    pool: &DbPool,
    store: &dyn BlobStore,
    user_id: &str,
) -> Result<bool, AppError> {
    let Some(bytes) = content(pool, user_id).await? else {
        return Ok(false);
    };
    let sha: [u8; 32] = Sha256::digest(&bytes).into();
    let digest = hex::encode(sha);
    let latest: Option<(i64, String)> = sqlx::query_as(
        "SELECT seq, digest FROM e2ee_keyrings WHERE owner_id = ? ORDER BY seq DESC LIMIT 1",
    )
    .bind(user_id)
    .fetch_optional(pool)
    .await?;
    if latest.as_ref().is_some_and(|(_, d)| *d == digest) {
        return Ok(false);
    }
    let mut seq = latest.map_or(1, |(s, _)| s + 1);
    let blob_id = uuid::Uuid::new_v4().to_string();
    let len = bytes.len() as u64;
    let mut skipped = 0;
    let key = loop {
        let key = blobs::keyring_key(user_id, seq);
        let reader: Reader = Box::pin(std::io::Cursor::new(bytes.clone()));
        match store.put(&key, reader, len, sha).await {
            Ok(()) => break key,
            Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => {
                let known: Option<i64> =
                    sqlx::query_scalar("SELECT 1 FROM blobs WHERE store = ? AND key = ?")
                        .bind(store.name())
                        .bind(&key)
                        .fetch_optional(pool)
                        .await?;
                // Another refresh got this number first.
                if known.is_some() || skipped >= MAX_SKIPPED {
                    return Ok(false);
                }
                // Left by a write that a crash cut short before its row
                // was added. It's kept (the scan lists it); the next number
                // is used, so the keyring doesn't stop being written.
                tracing::warn!(
                    user_id,
                    seq,
                    "Keyring: an unknown object has this number; using the next"
                );
                skipped += 1;
                seq += 1;
            }
            Err(e) => return Err(AppError::Internal(format!("Writing a keyring failed: {e}"))),
        }
    };
    let mut tx = pool.begin().await?;
    let inserted = sqlx::query(
        "INSERT INTO blobs (id, store, key, kind, owner_type, owner_id, size, sha256)
         VALUES (?, ?, ?, 'keyring', ?, ?, ?, ?) ON CONFLICT DO NOTHING",
    )
    .bind(&blob_id)
    .bind(store.name())
    .bind(&key)
    .bind(ACCOUNT_TARGET)
    .bind(user_id)
    .bind(i64::try_from(len).unwrap_or(i64::MAX))
    .bind(&digest)
    .execute(&mut *tx)
    .await?;
    let recorded = if inserted.rows_affected() == 1 {
        sqlx::query(
            "INSERT INTO e2ee_keyrings (owner_id, seq, blob_id, digest) VALUES (?, ?, ?, ?)
             ON CONFLICT DO NOTHING",
        )
        .bind(user_id)
        .bind(seq)
        .bind(&blob_id)
        .bind(&digest)
        .execute(&mut *tx)
        .await?
        .rows_affected()
            == 1
    } else {
        false
    };
    if !recorded {
        drop(tx);
        // Nobody knows this object: it's ours to remove.
        let _ = store.delete(&key).await;
        return Ok(false);
    }
    let old: Vec<String> =
        sqlx::query_scalar("SELECT blob_id FROM e2ee_keyrings WHERE owner_id = ? AND seq <= ?")
            .bind(user_id)
            .bind(seq - KEEP)
            .fetch_all(&mut *tx)
            .await?;
    sqlx::query("DELETE FROM e2ee_keyrings WHERE owner_id = ? AND seq <= ?")
        .bind(user_id)
        .bind(seq - KEEP)
        .execute(&mut *tx)
        .await?;
    for blob in &old {
        gc::release_in(&mut tx, blob, "keyring_replaced").await?;
    }
    changes::record_target(&mut tx, ACCOUNT_TARGET, user_id, "", changes::KEYS).await?;
    tx.commit().await?;
    changes::wake();
    Ok(true)
}

/// Refresh after a request changed keys; a failure is logged, the sweep
/// tries again.
pub async fn refresh_quietly(pool: &DbPool, store: &dyn BlobStore, user_id: &str) {
    if let Err(e) = refresh(pool, store, user_id).await {
        tracing::warn!(user_id, error = %e, "Keyring: refresh failed; the sweep will retry");
    }
}

/// Refresh every E2EE account. Returns how many objects were written.
pub async fn sweep(pool: &DbPool, store: &dyn BlobStore) -> Result<u64, AppError> {
    let users: Vec<String> = sqlx::query_scalar("SELECT user_id FROM e2ee_accounts")
        .fetch_all(pool)
        .await?;
    let mut written = 0;
    for user in users {
        if refresh(pool, store, &user).await? {
            written += 1;
        }
    }
    Ok(written)
}
