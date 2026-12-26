//! A native E2EE test client built on `irondrive-crypto` (client feature):
//! it makes keys, slots and signatures the way the desktop app and the
//! browser will, and talks to the server through the JSON API only.

use irondrive_crypto::account::AccountKeys;
use irondrive_crypto::kdf::{password_keys, PasswordKeys, KDF_V1};
use irondrive_crypto::records::RecoveryChallenge;
use irondrive_crypto::recovery::{self as rk, RecoveryKey, RecoveryKeys};
use irondrive_crypto::seal::KEM_XWING;
use irondrive_crypto::slots::{self, SlotKind, SlotRecipient, SlotRecord};
use irondrive_crypto::strength::check_password;
use irondrive_crypto::{Id, Key};
use rocket::local::asynchronous::Client;
use rocket::serde::json::serde_json::{json, Value};

use super::{anon, get, post};
use crate::services::e2ee::b64;

pub fn new_id() -> Id {
    Id::from_bytes(*uuid::Uuid::new_v4().as_bytes())
}

pub fn salt16() -> [u8; 16] {
    *uuid::Uuid::new_v4().as_bytes()
}

pub fn b(bytes: &[u8]) -> String {
    b64::encode(bytes)
}

pub fn unb(v: &Value) -> Vec<u8> {
    b64::decode(v.as_str().expect("base64 string")).expect("valid base64")
}

/// KDF v1 for a password, as a client runs it.
pub fn derive(password: &str, salt: &[u8]) -> PasswordKeys {
    password_keys(KDF_V1, password, salt).unwrap()
}

pub fn auth_text(keys: &PasswordKeys) -> String {
    b(keys.auth_key.as_bytes())
}

/// An ID as JSON: `null` for the nil ID.
pub fn id_json(id: &Id) -> Value {
    if id.is_nil() {
        Value::Null
    } else {
        json!(id.to_hyphenated())
    }
}

/// A slot row as JSON, signed by `signer`.
pub fn slot_json(record: &SlotRecord, signer: &AccountKeys) -> Value {
    let sig = record.sign(signer.signing()).unwrap();
    json!({
        "slot_id": record.slot_id.to_hyphenated(),
        "kind": record.kind as u8,
        "ark_version": record.ark_version,
        "recipient_id": id_json(&record.recipient_id),
        "recipient_key_version": record.recipient_key_version,
        "kem_id": record.kem_id,
        "sealed_ark": b(&record.sealed_ark),
        "created_by_device": id_json(&record.created_by_device),
        "signature": b(&sig),
    })
}

/// A client's view of one E2EE account.
pub struct Account {
    pub username: String,
    pub password: String,
    pub user_id: String,
    pub uid: Id,
    /// A session token.
    pub token: String,
    pub ark: Key,
    pub ark_version: u32,
    pub keys: AccountKeys,
    pub kdf_salt: [u8; 16],
    pub password_slot_id: Option<Id>,
    pub recovery: Option<Recovery>,
}

pub struct Recovery {
    pub key: RecoveryKey,
    pub recovery_id: Id,
    pub salt: [u8; 16],
    pub slot_id: Id,
}

impl Recovery {
    pub fn keys(&self, uid: &Id) -> RecoveryKeys {
        self.key.derive(uid, &self.salt).unwrap()
    }
}

impl Account {
    /// Fresh keys for a signed-in user; nothing is sent yet.
    pub fn new(username: &str, password: &str, user_id: &str, token: &str) -> Self {
        assert!(
            check_password(password, &[username]).acceptable(),
            "the client refuses weak passwords"
        );
        Account {
            username: username.into(),
            password: password.into(),
            user_id: user_id.into(),
            uid: Id::parse(user_id).unwrap(),
            token: token.into(),
            ark: Key::generate().unwrap(),
            ark_version: 1,
            keys: AccountKeys::generate().unwrap(),
            kdf_salt: salt16(),
            password_slot_id: None,
            recovery: None,
        }
    }

    pub fn password_keys(&self) -> PasswordKeys {
        derive(&self.password, &self.kdf_salt)
    }

    /// The login secret the server checks: the auth key for client login.
    pub fn login_secret(&self) -> String {
        auth_text(&self.password_keys())
    }

    pub fn password_slot(&mut self, slot_key: &Key) -> Value {
        let slot_id = new_id();
        let wrapped =
            slots::wrap_password_slot(slot_key, &self.uid, &slot_id, self.ark_version, &self.ark)
                .unwrap();
        self.password_slot_id = Some(slot_id);
        slot_json(
            &SlotRecord {
                slot_id,
                user_id: self.uid,
                kind: SlotKind::Password,
                ark_version: self.ark_version,
                recipient_id: Id::NIL,
                recipient_key_version: 0,
                kem_id: 0,
                sealed_ark: wrapped.to_vec(),
                created_by_device: Id::NIL,
            },
            &self.keys,
        )
    }

    /// A new recovery key and its `recovery_key` JSON.
    pub fn new_recovery_key(&mut self) -> Value {
        let recovery = Recovery {
            key: RecoveryKey::generate().unwrap(),
            recovery_id: new_id(),
            salt: rk::new_salt().unwrap(),
            slot_id: new_id(),
        };
        let keys = recovery.keys(&self.uid);
        let recipient = SlotRecipient::Recovery {
            recovery_id: recovery.recovery_id,
        };
        let sealed = slots::seal_slot(
            keys.kem.public_key(),
            &recipient,
            &self.uid,
            self.ark_version,
            &self.ark,
        )
        .unwrap();
        let record = SlotRecord {
            slot_id: recovery.slot_id,
            user_id: self.uid,
            kind: SlotKind::Recovery,
            ark_version: self.ark_version,
            recipient_id: recovery.recovery_id,
            recipient_key_version: 0,
            kem_id: KEM_XWING,
            sealed_ark: sealed,
            created_by_device: Id::NIL,
        };
        let public = keys.public_keys();
        let out = json!({
            "salt": b(&recovery.salt),
            "public_key": b(&public.kem.to_bytes()),
            "signing_public_key": b(&public.sig.to_bytes()),
            "slot": slot_json(&record, &self.keys),
        });
        self.recovery = Some(recovery);
        out
    }

    pub fn bundle_json(&self, key_version: u32) -> Value {
        let bundle = self
            .keys
            .bundle(&self.uid, key_version, crate::services::e2ee::now_secs());
        let sig = self.keys.sign_bundle(&bundle);
        json!({
            "key_version": key_version,
            "sig_alg": bundle.keys.sig.sig_alg(),
            "sig_pub": b(&bundle.keys.sig.to_bytes()),
            "kem_id": bundle.keys.kem.kem_id(),
            "kem_pub": b(&bundle.keys.kem.to_bytes()),
            "created_at": bundle.created_at,
            "signature": b(&sig),
        })
    }

    /// The setup request for client login, with a password slot and a
    /// recovery key (the defaults of §18).
    pub fn setup_json(&mut self) -> Value {
        let pk = self.password_keys();
        let slot = self.password_slot(&pk.slot_key);
        let recovery = self.new_recovery_key();
        let enc_private = self.keys.wrap(&self.ark, &self.uid, 1, 1).unwrap();
        json!({
            "password": self.password,
            "login": "client",
            "kdf": { "version": 1, "salt": b(&self.kdf_salt) },
            "auth_key": auth_text(&pk),
            "ark_version": 1,
            "bundle": self.bundle_json(1),
            "enc_private": b(&enc_private),
            "password_slot": slot,
            "recovery_key": recovery,
            "no_recovery": false,
        })
    }

    pub async fn setup(&mut self, client: &Client) -> Value {
        let body = self.setup_json();
        let (s, v) = post(client, &self.token, "/api/v1/e2ee/account", body).await;
        assert_eq!(s.code, 200, "{v}");
        v
    }

    /// Sign in with the derived key, as a client does after prelogin.
    pub async fn login(&self, client: &Client, password: &str) -> (u16, Value) {
        let (s, pre) = anon(
            client,
            "/api/v1/auth/prelogin",
            json!({ "username": self.username }),
        )
        .await;
        assert_eq!(s.code, 200, "{pre}");
        let keys = derive(password, &unb(&pre["salt"]));
        let (s, v) = anon(
            client,
            "/api/v1/auth/login",
            json!({ "username": self.username, "auth_key": auth_text(&keys) }),
        )
        .await;
        (s.code, v)
    }

    /// Fetch the account and open it with the password, checking every
    /// signature and key on the way, as a client must.
    pub async fn open_with_password(&self, client: &Client, token: &str, password: &str) -> Key {
        let (s, state) = get(client, token, "/api/v1/e2ee/account").await;
        assert_eq!(s.code, 200, "{state}");
        let keys = derive(password, &unb(&state["kdf"]["salt"]));
        let slot = state["slots"]
            .as_array()
            .unwrap()
            .iter()
            .find(|s| s["kind"] == 2)
            .expect("a password slot");
        let ark = slots::open_password_slot(
            &keys.slot_key,
            &self.uid,
            &Id::parse(slot["slot_id"].as_str().unwrap()).unwrap(),
            slot["ark_version"].as_u64().unwrap() as u32,
            &unb(&slot["sealed_ark"]),
        )
        .unwrap();
        self.check_private_keys(&ark, &state);
        ark
    }

    /// `enc_private` opens with `ark` and matches the signed bundle.
    pub fn check_private_keys(&self, ark: &Key, state: &Value) {
        let kv = state["key_version"].as_u64().unwrap() as u32;
        let av = state["ark_version"].as_u64().unwrap() as u32;
        let opened = AccountKeys::open(ark, &self.uid, kv, av, &unb(&state["enc_private"]))
            .expect("enc_private opens with the ARK");
        // The account state lists every bundle; recovery hands out one.
        let bundle = match state.get("bundles") {
            Some(list) => list
                .as_array()
                .unwrap()
                .iter()
                .find(|b| b["key_version"] == kv)
                .unwrap(),
            None => &state["bundle"],
        };
        assert_eq!(
            opened.public_keys().sig.to_bytes().to_vec(),
            unb(&bundle["sig_pub"])
        );
        assert_eq!(opened.public_keys().kem.to_bytes(), unb(&bundle["kem_pub"]));
    }

    /// Sign the server's recovery challenge.
    pub fn sign_challenge(&self, recovery: &RecoveryKeys, ch: &Value) -> String {
        let record = RecoveryChallenge {
            user_id: Id::parse(ch["user_id"].as_str().unwrap()).unwrap(),
            recovery_id: Id::parse(ch["recovery_id"].as_str().unwrap()).unwrap(),
            challenge: unb(&ch["challenge"]).try_into().unwrap(),
        };
        b(&recovery.sign_challenge(&record))
    }
}
