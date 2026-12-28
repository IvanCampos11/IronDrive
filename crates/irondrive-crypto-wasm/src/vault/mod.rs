//! The keys of one signed-in account, kept inside WASM memory (§12.2.1).
//!
//! The crypto Worker holds one `Vault`. It opens the account root key (ARK)
//! through a slot, opens the account's private keys, and from then on makes
//! slots, certificates and signatures. Its methods take and return the
//! server's JSON (base64 fields, IDs as strings, `null` for the nil ID) and
//! never return the ARK, the account keys or the device seeds, except
//! `deviceSeeds()`, which the Worker encrypts for IndexedDB at once.
//!
//! Everything an account state brings is checked before it's trusted: the
//! bundle's own signature, the slot's signature by that bundle's key, and
//! that `enc_private` opens to exactly the bundle's public keys.

mod device;
mod drive;
mod json;
mod recovery;

use irondrive_crypto::account::AccountKeys;
use irondrive_crypto::records::{DeviceCertificate, PublicKeys};
use irondrive_crypto::seal::KEM_XWING;
use irondrive_crypto::slots::{self, SlotKind, SlotRecipient, SlotRecord};
use irondrive_crypto::{Error, Id, Key};
use serde_json::{json, Value};
use wasm_bindgen::prelude::*;

use self::device::DeviceKeys;
use self::drive::Drive;
use self::json::{bad, bundle_from, bytes, id_field, id_json, new_id, num32, parse, slot_from};
use self::recovery::Recovery;
use crate::b64;
use crate::js;

/// One account's keys.
#[wasm_bindgen]
#[derive(Default)]
pub struct Vault {
    user: Option<Id>,
    ark: Option<(Key, u32)>,
    account: Option<(AccountKeys, u32)>,
    device: Option<DeviceKeys>,
    recovery: Option<Recovery>,
    slot_keys: Vec<(u32, Key)>,
    next_handle: u32,
    /// The E2EE library's keys, once it's open.
    drive: Drive,
}

impl Vault {
    fn user(&self) -> Result<Id, JsError> {
        self.user.ok_or_else(|| JsError::new("locked"))
    }

    fn ark(&self) -> Result<(&Key, u32), JsError> {
        self.ark
            .as_ref()
            .map(|(k, v)| (k, *v))
            .ok_or_else(|| JsError::new("locked"))
    }

    fn account(&self) -> Result<&AccountKeys, JsError> {
        self.account
            .as_ref()
            .map(|(k, _)| k)
            .ok_or_else(|| JsError::new("locked"))
    }

    fn device(&self) -> Result<&DeviceKeys, JsError> {
        self.device
            .as_ref()
            .ok_or_else(|| JsError::new("no_device"))
    }

    fn take_slot_key(&mut self, handle: u32) -> Result<Key, JsError> {
        let at = self
            .slot_keys
            .iter()
            .position(|(h, _)| *h == handle)
            .ok_or_else(|| JsError::new("no_slot_key"))?;
        Ok(self.slot_keys.swap_remove(at).1)
    }

    /// A slot row as JSON, signed by the account key.
    fn signed_slot(&self, record: &SlotRecord) -> Result<Value, JsError> {
        let sig = record.sign(self.account()?.signing()).map_err(js)?;
        Ok(json!({
            "slot_id": record.slot_id.to_hyphenated(),
            "kind": record.kind as u8,
            "ark_version": record.ark_version,
            "recipient_id": id_json(&record.recipient_id),
            "recipient_key_version": record.recipient_key_version,
            "kem_id": record.kem_id,
            "sealed_ark": b64::encode(&record.sealed_ark),
            "created_by_device": id_json(&record.created_by_device),
            "signature": b64::encode(&sig),
        }))
    }

    /// The ARK sealed to a device, as a signed slot.
    fn device_slot(&self, device_id: &Id, keys: &PublicKeys) -> Result<Value, JsError> {
        let user = self.user()?;
        let (ark, ark_version) = self.ark()?;
        let recipient = SlotRecipient::Device {
            device_id: *device_id,
        };
        let sealed =
            slots::seal_slot(&keys.kem, &recipient, &user, ark_version, ark).map_err(js)?;
        self.signed_slot(&SlotRecord {
            slot_id: new_id()?,
            user_id: user,
            kind: SlotKind::Device,
            ark_version,
            recipient_id: *device_id,
            recipient_key_version: 0,
            kem_id: KEM_XWING,
            sealed_ark: sealed,
            created_by_device: Id::NIL,
        })
    }

    /// Open the account's keys with the ARK and check them, the slot that
    /// gave the ARK, and the bundle against each other. Keeps them on
    /// success; returns a summary for the page.
    fn finish_open(&mut self, o: Opened<'_>) -> Result<String, JsError> {
        let bundle = bundle_from(&o.user, o.bundle)?;
        if bundle.key_version != o.key_version || o.slot.ark_version != o.ark_version {
            return Err(JsError::new("malformed"));
        }
        o.slot.verify(&bundle.keys.sig, o.slot_sig).map_err(js)?;
        let keys = AccountKeys::open(&o.ark, &o.user, o.key_version, o.ark_version, o.enc_private)
            .map_err(js)?;
        if keys.public_keys() != bundle.keys {
            return Err(js(Error::InvalidKey));
        }
        self.user = Some(o.user);
        self.ark = Some((o.ark, o.ark_version));
        self.account = Some((keys, o.key_version));
        Ok(json!({
            "user_id": o.user.to_hyphenated(),
            "ark_version": o.ark_version,
            "key_version": o.key_version,
            "sig_pub": b64::encode(&bundle.keys.sig.to_bytes()),
        })
        .to_string())
    }

    /// The current bundle of an account state and its slot of `kind` (for
    /// `recipient`, if given).
    fn state_parts<'a>(
        user: &Id,
        state: &'a Value,
        kind: SlotKind,
        recipient: Option<&Id>,
    ) -> Result<StateParts<'a>, JsError> {
        let key_version = num32(state, "key_version")?;
        let ark_version = num32(state, "ark_version")?;
        let bundle = state
            .get("bundles")
            .and_then(Value::as_array)
            .and_then(|list| {
                list.iter()
                    .find(|b| num32(b, "key_version").ok() == Some(key_version))
            })
            .ok_or_else(|| bad("bundles"))?;
        let slots = state
            .get("slots")
            .and_then(Value::as_array)
            .ok_or_else(|| bad("slots"))?;
        for v in slots {
            let (slot, slot_sig) = slot_from(user, v)?;
            if slot.kind == kind && recipient.is_none_or(|r| *r == slot.recipient_id) {
                return Ok(StateParts {
                    bundle,
                    slot,
                    slot_sig,
                    key_version,
                    ark_version,
                    enc_private: bytes(state, "enc_private")?,
                });
            }
        }
        Err(JsError::new("no_slot"))
    }

    fn approval_for(
        &self,
        device_id: &str,
        name: &str,
        keys: &PublicKeys,
        created_at: f64,
    ) -> Result<Value, JsError> {
        let user = self.user()?;
        let device = Id::parse(device_id).map_err(js)?;
        let cert = DeviceCertificate {
            user_id: user,
            device_id: device,
            keys: keys.clone(),
            name: name.to_string(),
            created_at: created_at as u64,
        };
        let signature = self.account()?.signing().sign(&cert.encode().map_err(js)?);
        Ok(json!({
            "certificate": { "created_at": cert.created_at, "signature": b64::encode(&signature) },
            "slot": self.device_slot(&device, keys)?,
        }))
    }
}

/// What `finish_open` checks and keeps.
struct Opened<'a> {
    user: Id,
    ark: Key,
    ark_version: u32,
    key_version: u32,
    bundle: &'a Value,
    enc_private: &'a [u8],
    slot: &'a SlotRecord,
    slot_sig: &'a [u8],
}

/// An account state's current bundle and one of its slots.
struct StateParts<'a> {
    bundle: &'a Value,
    slot: SlotRecord,
    slot_sig: Vec<u8>,
    key_version: u32,
    ark_version: u32,
    enc_private: Vec<u8>,
}

#[wasm_bindgen]
impl Vault {
    #[wasm_bindgen(constructor)]
    pub fn new() -> Vault {
        Vault::default()
    }

    /// Whether the ARK and the account keys are open.
    #[wasm_bindgen(js_name = isUnlocked)]
    pub fn is_unlocked(&self) -> bool {
        self.ark.is_some() && self.account.is_some()
    }

    /// Forget every key: the ARK, the account keys, this device's keys, a
    /// recovery key being set up, any password-slot keys and the library's
    /// keys.
    pub fn lock(&mut self) {
        *self = Vault {
            next_handle: self.next_handle,
            ..Vault::default()
        };
    }

    /// Keep a password-slot key from the Argon2id Worker; returns a handle.
    #[wasm_bindgen(js_name = addSlotKey)]
    pub fn add_slot_key(&mut self, key: &[u8]) -> Result<u32, JsError> {
        let key = Key::from_slice(key).map_err(js)?;
        self.next_handle += 1;
        self.slot_keys.push((self.next_handle, key));
        Ok(self.next_handle)
    }

    #[wasm_bindgen(js_name = dropSlotKey)]
    pub fn drop_slot_key(&mut self, handle: u32) {
        self.slot_keys.retain(|(h, _)| *h != handle);
    }

    // --- Setting up (§18) ---

    /// New keys for `user_id`: an ARK (version 1) and account keys (key
    /// version 1). Nothing is stored on the server until setup is sent.
    pub fn create(&mut self, user_id: &str) -> Result<(), JsError> {
        let user = Id::parse(user_id).map_err(js)?;
        self.lock();
        self.user = Some(user);
        self.ark = Some((Key::generate().map_err(js)?, 1));
        self.account = Some((AccountKeys::generate().map_err(js)?, 1));
        Ok(())
    }

    /// `{"bundle", "enc_private"}` for the setup request.
    #[wasm_bindgen(js_name = setupParts)]
    pub fn setup_parts(&self, created_at: f64) -> Result<String, JsError> {
        let user = self.user()?;
        let (ark, ark_version) = self.ark()?;
        let (keys, key_version) = self
            .account
            .as_ref()
            .ok_or_else(|| JsError::new("locked"))?;
        let bundle = keys.bundle(&user, *key_version, created_at as u64);
        let sig = keys.sign_bundle(&bundle);
        let enc_private = keys
            .wrap(ark, &user, *key_version, ark_version)
            .map_err(js)?;
        Ok(json!({
            "bundle": {
                "key_version": key_version,
                "sig_alg": bundle.keys.sig.sig_alg(),
                "sig_pub": b64::encode(&bundle.keys.sig.to_bytes()),
                "kem_id": bundle.keys.kem.kem_id(),
                "kem_pub": b64::encode(&bundle.keys.kem.to_bytes()),
                "created_at": bundle.created_at,
                "signature": b64::encode(&sig),
            },
            "enc_private": b64::encode(&enc_private),
        })
        .to_string())
    }

    /// A password slot for the current ARK, under the slot key `handle`
    /// (used up).
    #[wasm_bindgen(js_name = passwordSlot)]
    pub fn password_slot(&mut self, handle: u32) -> Result<String, JsError> {
        let slot_key = self.take_slot_key(handle)?;
        let user = self.user()?;
        let (ark, ark_version) = self.ark()?;
        let slot_id = new_id()?;
        let wrapped =
            slots::wrap_password_slot(&slot_key, &user, &slot_id, ark_version, ark).map_err(js)?;
        Ok(self
            .signed_slot(&SlotRecord {
                slot_id,
                user_id: user,
                kind: SlotKind::Password,
                ark_version,
                recipient_id: Id::NIL,
                recipient_key_version: 0,
                kem_id: 0,
                sealed_ark: wrapped.to_vec(),
                created_by_device: Id::NIL,
            })?
            .to_string())
    }

    // --- Unlocking ---

    /// Open an account state (`GET /api/v1/e2ee/account`) with the password
    /// slot key `handle` (used up).
    #[wasm_bindgen(js_name = openWithPassword)]
    pub fn open_with_password(&mut self, handle: u32, state: &str) -> Result<String, JsError> {
        let slot_key = self.take_slot_key(handle)?;
        let state = parse(state)?;
        let user = id_field(&state, "user_id")?;
        let p = Self::state_parts(&user, &state, SlotKind::Password, None)?;
        let ark = slots::open_password_slot(
            &slot_key,
            &user,
            &p.slot.slot_id,
            p.ark_version,
            &p.slot.sealed_ark,
        )
        .map_err(js)?;
        self.finish_open(Opened {
            user,
            ark,
            ark_version: p.ark_version,
            key_version: p.key_version,
            bundle: p.bundle,
            enc_private: &p.enc_private,
            slot: &p.slot,
            slot_sig: &p.slot_sig,
        })
    }

    /// Open an account state with this device's slot.
    #[wasm_bindgen(js_name = openWithDevice)]
    pub fn open_with_device(&mut self, device_id: &str, state: &str) -> Result<String, JsError> {
        let device = Id::parse(device_id).map_err(js)?;
        let state = parse(state)?;
        let user = id_field(&state, "user_id")?;
        let p = Self::state_parts(&user, &state, SlotKind::Device, Some(&device))?;
        let recipient = SlotRecipient::Device { device_id: device };
        let ark = slots::open_slot(
            &self.device()?.kem,
            &recipient,
            &user,
            p.ark_version,
            &p.slot.sealed_ark,
        )
        .map_err(js)?;
        self.finish_open(Opened {
            user,
            ark,
            ark_version: p.ark_version,
            key_version: p.key_version,
            bundle: p.bundle,
            enc_private: &p.enc_private,
            slot: &p.slot,
            slot_sig: &p.slot_sig,
        })
    }
}

#[cfg(test)]
mod tests;
