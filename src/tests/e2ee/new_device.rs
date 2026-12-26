//! A second device for the test client: its own keys, the pairing codes,
//! and the approving side's certificate and slot.

use irondrive_crypto::codes::{pairing_commitment, pairing_digits, pairing_qr_payload};
use irondrive_crypto::records::{DeviceCertificate, PublicKeys};
use irondrive_crypto::seal::{KemSecretKey, KEM_XWING};
use irondrive_crypto::sign::SigningKey;
use irondrive_crypto::slots::{self, SlotKind, SlotRecipient, SlotRecord};
use irondrive_crypto::{Id, Key};
use rocket::local::asynchronous::Client;
use rocket::serde::json::serde_json::{json, Value};

use super::client::{b, slot_json, unb};
use super::{anon, get, Account};

pub fn random32() -> [u8; 32] {
    let mut out = [0u8; 32];
    out[..16].copy_from_slice(uuid::Uuid::new_v4().as_bytes());
    out[16..].copy_from_slice(uuid::Uuid::new_v4().as_bytes());
    out
}

pub struct NewDevice {
    pub id: String,
    pub did: Id,
    pub name: String,
    pub token: String,
    pub signing: SigningKey,
    pub kem: KemSecretKey,
    /// The pairing secret `R`.
    pub r: [u8; 32],
}

impl NewDevice {
    /// Fresh keys, not signed in.
    pub fn with_keys(name: &str) -> Self {
        NewDevice {
            id: String::new(),
            did: Id::NIL,
            name: name.into(),
            token: String::new(),
            signing: SigningKey::from_seed(&Key::generate().unwrap()),
            kem: KemSecretKey::generate().unwrap(),
            r: random32(),
        }
    }

    /// Sign in to `account` as a device, pending approval or not.
    pub async fn sign_in(client: &Client, account: &Account, name: &str, pending: bool) -> Self {
        let mut device = Self::with_keys(name);
        let (s, v) = anon(
            client,
            "/api/v1/auth/login",
            json!({
                "username": account.username,
                "auth_key": account.login_secret(),
                "device_name": name,
                "pending": pending,
            }),
        )
        .await;
        assert_eq!(s.code, 200, "{v}");
        assert_eq!(
            v["device"]["state"],
            if pending { "pending" } else { "active" }
        );
        device.id = v["device"]["id"].as_str().unwrap().to_string();
        device.did = Id::parse(&device.id).unwrap();
        device.token = v["token"].as_str().unwrap().to_string();
        device
    }

    pub fn keys(&self) -> PublicKeys {
        PublicKeys {
            sig: self.signing.verifying_key(),
            kem: self.kem.public_key().clone(),
        }
    }

    pub fn keys_json(&self) -> Value {
        keys_json(&self.keys())
    }

    pub fn commitment(&self) -> [u8; 32] {
        pairing_commitment(&self.keys(), &self.r)
    }

    /// The digits this device's screen shows for nonce `n`.
    pub fn digits(&self, n: &[u8; 32]) -> u32 {
        pairing_digits(&self.keys(), &self.r, n)
    }

    /// The QR code on this device's screen.
    pub fn qr(&self, pairing_id: &Id) -> Vec<u8> {
        pairing_qr_payload(pairing_id, &self.keys()).to_vec()
    }

    pub fn url(&self, step: &str) -> String {
        format!("/api/v1/devices/{}/{step}", self.id)
    }

    /// Open the device's slot with its own key: the ARK.
    pub async fn open(&self, client: &Client, account: &Account) -> Key {
        let (s, state) = get(client, &self.token, "/api/v1/e2ee/account").await;
        assert_eq!(s.code, 200, "{state}");
        let ark_version = state["ark_version"].as_u64().unwrap() as u32;
        let slot = state["slots"]
            .as_array()
            .unwrap()
            .iter()
            .find(|s| s["kind"] == 1 && s["recipient_id"] == json!(self.id))
            .expect("a slot for this device");
        assert_eq!(slot["ark_version"], ark_version);
        slots::open_slot(
            &self.kem,
            &SlotRecipient::Device {
                device_id: self.did,
            },
            &account.uid,
            ark_version,
            &unb(&slot["sealed_ark"]),
        )
        .unwrap()
    }
}

pub fn keys_json(keys: &PublicKeys) -> Value {
    json!({
        "sig_alg": keys.sig.sig_alg(),
        "sig_pub": b(&keys.sig.to_bytes()),
        "kem_id": keys.kem.kem_id(),
        "kem_pub": b(&keys.kem.to_bytes()),
    })
}

/// A device slot: the account's ARK sealed to the device, signed by the
/// account key.
pub fn device_slot(account: &Account, device_id: &Id, keys: &PublicKeys, by: Id) -> Value {
    let recipient = SlotRecipient::Device {
        device_id: *device_id,
    };
    let sealed = slots::seal_slot(
        &keys.kem,
        &recipient,
        &account.uid,
        account.ark_version,
        &account.ark,
    )
    .unwrap();
    slot_json(
        &SlotRecord {
            slot_id: super::client::new_id(),
            user_id: account.uid,
            kind: SlotKind::Device,
            ark_version: account.ark_version,
            recipient_id: *device_id,
            recipient_key_version: 0,
            kem_id: KEM_XWING,
            sealed_ark: sealed,
            created_by_device: by,
        },
        &account.keys,
    )
}

/// What the approving side sends: the certificate and the device slot.
pub fn approval(account: &Account, device_id: &Id, name: &str, keys: &PublicKeys) -> Value {
    let cert = DeviceCertificate {
        user_id: account.uid,
        device_id: *device_id,
        keys: keys.clone(),
        name: name.to_string(),
        created_at: crate::services::e2ee::now_secs(),
    };
    let signature = account.keys.signing().sign(&cert.encode().unwrap());
    json!({
        "certificate": { "created_at": cert.created_at, "signature": b(&signature) },
        "slot": device_slot(account, device_id, keys, Id::NIL),
    })
}

/// A device approving itself after opening the ARK with the password.
pub fn self_approval(account: &Account, device: &NewDevice, kind: &str) -> Value {
    let mut body = approval(account, &device.did, &device.name, &device.keys());
    body["keys"] = device.keys_json();
    body["kind"] = json!(kind);
    body
}
