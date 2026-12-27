//! The recovery key (§11.1): making one at setup, and signing in with it.

use irondrive_crypto::records::RecoveryChallenge;
use irondrive_crypto::recovery::{self as rk, RecoveryKey, RecoveryKeys};
use irondrive_crypto::seal::KEM_XWING;
use irondrive_crypto::slots::{self, SlotKind, SlotRecipient, SlotRecord};
use irondrive_crypto::Id;
use serde_json::json;
use wasm_bindgen::prelude::*;

use super::json::{bad, bytes, id_field, new_id, num32, pairing_secret, parse, slot_from};
use super::{Opened, Vault};
use crate::b64;
use crate::js;

pub(super) struct Recovery {
    key: RecoveryKey,
    keys: RecoveryKeys,
    recovery_id: Id,
    salt: [u8; 16],
}

#[wasm_bindgen]
impl Vault {
    /// A new recovery key (§11.1), kept until `recoveryKeyRequest` or
    /// `lock`. Returns its printed form, for the user to write down.
    #[wasm_bindgen(js_name = newRecoveryKey)]
    pub fn new_recovery_key(&mut self) -> Result<String, JsError> {
        let user = self.user()?;
        let key = RecoveryKey::generate().map_err(js)?;
        let salt = rk::new_salt().map_err(js)?;
        let keys = key.derive(&user, &salt).map_err(js)?;
        let printed = key.to_display().to_string();
        self.recovery = Some(Recovery {
            key,
            keys,
            recovery_id: new_id()?,
            salt,
        });
        Ok(printed)
    }

    /// `{"salt", "public_key", "signing_public_key", "slot"}` for the
    /// recovery key made by `newRecoveryKey`.
    #[wasm_bindgen(js_name = recoveryKeyRequest)]
    pub fn recovery_key_request(&self) -> Result<String, JsError> {
        let user = self.user()?;
        let (ark, ark_version) = self.ark()?;
        let rec = self
            .recovery
            .as_ref()
            .ok_or_else(|| JsError::new("no_recovery_key"))?;
        let recipient = SlotRecipient::Recovery {
            recovery_id: rec.recovery_id,
        };
        let sealed = slots::seal_slot(
            rec.keys.kem.public_key(),
            &recipient,
            &user,
            ark_version,
            ark,
        )
        .map_err(js)?;
        let slot = self.signed_slot(&SlotRecord {
            slot_id: new_id()?,
            user_id: user,
            kind: SlotKind::Recovery,
            ark_version,
            recipient_id: rec.recovery_id,
            recipient_key_version: 0,
            kem_id: KEM_XWING,
            sealed_ark: sealed,
            created_by_device: Id::NIL,
        })?;
        let public = rec.keys.public_keys();
        Ok(json!({
            "salt": b64::encode(&rec.salt),
            "public_key": b64::encode(&public.kem.to_bytes()),
            "signing_public_key": b64::encode(&public.sig.to_bytes()),
            "slot": slot,
        })
        .to_string())
    }

    /// Whether `typed` is the recovery key made by `newRecoveryKey` (the
    /// "type it back" check, forgiving about case, spaces and look-alikes).
    #[wasm_bindgen(js_name = isPendingRecoveryKey)]
    pub fn is_pending_recovery_key(&self, typed: &str) -> bool {
        match (&self.recovery, RecoveryKey::parse(typed)) {
            (Some(rec), Ok(k)) => rk::same_secret(&rec.key, &k),
            _ => false,
        }
    }

    // --- Signing in with the recovery key (§11.1) ---

    /// Derive the recovery key's keys from `recover/start`'s answer. Throws
    /// `recovery_key_typo` for a key that doesn't parse.
    #[wasm_bindgen(js_name = startRecovery)]
    pub fn start_recovery(&mut self, typed: &str, start: &str) -> Result<(), JsError> {
        let v = parse(start)?;
        let user = id_field(&v, "user_id")?;
        let salt: [u8; 16] = bytes(&v, "salt")?.try_into().map_err(|_| bad("salt"))?;
        let key = RecoveryKey::parse(typed).map_err(js)?;
        let keys = key.derive(&user, &salt).map_err(js)?;
        self.lock();
        self.user = Some(user);
        self.recovery = Some(Recovery {
            key,
            keys,
            recovery_id: id_field(&v, "recovery_id")?,
            salt,
        });
        Ok(())
    }

    /// The recovery key's signature over the challenge record.
    #[wasm_bindgen(js_name = signRecoveryChallenge)]
    pub fn sign_recovery_challenge(&self, challenge: &str) -> Result<String, JsError> {
        let rec = self
            .recovery
            .as_ref()
            .ok_or_else(|| JsError::new("no_recovery_key"))?;
        let record = RecoveryChallenge {
            user_id: self.user()?,
            recovery_id: rec.recovery_id,
            challenge: pairing_secret(&b64::decode(challenge).ok_or_else(|| bad("challenge"))?)?,
        };
        Ok(b64::encode(&rec.keys.sign_challenge(&record)))
    }

    /// Open `recover/open`'s answer with the recovery key.
    #[wasm_bindgen(js_name = openWithRecovery)]
    pub fn open_with_recovery(&mut self, opened: &str) -> Result<String, JsError> {
        let v = parse(opened)?;
        let user = self.user()?;
        if id_field(&v, "user_id")? != user {
            return Err(bad("user_id"));
        }
        let rec = self
            .recovery
            .as_ref()
            .ok_or_else(|| JsError::new("no_recovery_key"))?;
        let slot = v.get("slot").ok_or_else(|| bad("slot"))?;
        let (record, sig) = slot_from(&user, slot)?;
        if record.kind != SlotKind::Recovery || record.recipient_id != rec.recovery_id {
            return Err(bad("slot"));
        }
        let ark_version = num32(&v, "ark_version")?;
        let recipient = SlotRecipient::Recovery {
            recovery_id: rec.recovery_id,
        };
        let ark = slots::open_slot(
            &rec.keys.kem,
            &recipient,
            &user,
            ark_version,
            &record.sealed_ark,
        )
        .map_err(js)?;
        let bundle = v.get("bundle").ok_or_else(|| bad("bundle"))?;
        let enc_private = bytes(&v, "enc_private")?;
        let key_version = num32(&v, "key_version")?;
        self.recovery = None;
        self.finish_open(Opened {
            user,
            ark,
            ark_version,
            key_version,
            bundle,
            enc_private: &enc_private,
            slot: &record,
            slot_sig: &sig,
        })
    }
}
