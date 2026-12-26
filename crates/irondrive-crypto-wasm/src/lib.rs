//! WASM bindings of `irondrive-crypto` for the browser client (§12.2.2).
//!
//! These are plain functions over byte arrays: enough for the test vectors,
//! the cross-client checks and measuring size and speed. The browser app
//! (slice 3) keeps keys inside its crypto Worker and builds on the same
//! crate. IDs are hyphenated UUID strings, keys and seeds 32-byte arrays.
//! Errors are `Error`s whose message is the crate's error code
//! (`decrypt_failed`, `unsupported_kem`, …).
//!
//! Features: `crypto` (default) has everything above. `strength` adds the
//! password rule of §11.3 (`checkPassword`), with zxcvbn's dictionaries. The
//! app builds it on its own (`--no-default-features --features strength`)
//! so only password screens download the dictionaries.

// `deny`, not `forbid`: the code `#[wasm_bindgen]` generates may allow
// unsafe for its glue. This crate itself has none; the crypto crate forbids it.
#![deny(unsafe_code)]

#[cfg(feature = "crypto")]
use irondrive_crypto::records::{self, Principal, PublicKeys};
#[cfg(feature = "crypto")]
use irondrive_crypto::seal::{self as hpke_seal, KemPublicKey, KemSecretKey, KEM_XWING};
#[cfg(feature = "crypto")]
use irondrive_crypto::sign::{SigningKey, VerifyingKey, SIG_ALG_ED25519};
#[cfg(feature = "crypto")]
use irondrive_crypto::wrap::{self as key_wrap, WrapContext, WrapKind};
#[cfg(feature = "crypto")]
use irondrive_crypto::{kdf, Error, Id, Key};
#[cfg(feature = "crypto")]
use serde_json::Value;
use wasm_bindgen::prelude::*;

#[cfg(feature = "crypto")]
mod b64;
#[cfg(feature = "crypto")]
mod files;
#[cfg(feature = "selftest")]
mod selftest;
#[cfg(feature = "strength")]
mod strength;
#[cfg(feature = "crypto")]
mod text;
#[cfg(feature = "crypto")]
mod vault;

#[cfg(feature = "crypto")]
pub(crate) fn js(e: Error) -> JsError {
    JsError::new(e.code())
}

#[cfg(feature = "crypto")]
pub(crate) fn id(text: &str) -> Result<Id, JsError> {
    Id::parse(text).map_err(js)
}

#[cfg(feature = "crypto")]
pub(crate) fn key(bytes: &[u8]) -> Result<Key, JsError> {
    Key::from_slice(bytes).map_err(js)
}

#[cfg(feature = "crypto")]
fn kem_secret(seed: &[u8]) -> Result<KemSecretKey, JsError> {
    KemSecretKey::from_seed(key(seed)?).map_err(js)
}

#[cfg(feature = "crypto")]
fn kem_public(bytes: &[u8]) -> Result<KemPublicKey, JsError> {
    KemPublicKey::from_bytes(KEM_XWING, bytes).map_err(js)
}

#[cfg(feature = "crypto")]
fn verifying(bytes: &[u8]) -> Result<VerifyingKey, JsError> {
    VerifyingKey::from_bytes(SIG_ALG_ED25519, bytes).map_err(js)
}

#[cfg(feature = "crypto")]
pub(crate) fn public_keys(sig_pub: &[u8], kem_pub: &[u8]) -> Result<PublicKeys, JsError> {
    Ok(PublicKeys {
        sig: verifying(sig_pub)?,
        kem: kem_public(kem_pub)?,
    })
}

/// The crate version.
#[wasm_bindgen]
pub fn version() -> String {
    env!("CARGO_PKG_VERSION").into()
}

/// 32 random bytes from `crypto.getRandomValues`: a key or a seed.
#[cfg(feature = "crypto")]
#[wasm_bindgen(js_name = randomKey)]
pub fn random_key() -> Result<Vec<u8>, JsError> {
    Ok(Key::generate().map_err(js)?.as_bytes().to_vec())
}

/// The X-Wing public key (1216 bytes) of a 32-byte seed.
#[cfg(feature = "crypto")]
#[wasm_bindgen(js_name = kemPublicKey)]
pub fn kem_public_key(seed: &[u8]) -> Result<Vec<u8>, JsError> {
    Ok(kem_secret(seed)?.public_key().to_bytes())
}

/// Seal v2 (§4.7) to an X-Wing public key.
#[cfg(feature = "crypto")]
#[wasm_bindgen]
pub fn seal(public_key: &[u8], info: &[u8], plaintext: &[u8]) -> Result<Vec<u8>, JsError> {
    hpke_seal::seal(&kem_public(public_key)?, info, plaintext).map_err(js)
}

/// Open a seal with the recipient's 32-byte seed.
#[cfg(feature = "crypto")]
#[wasm_bindgen(js_name = openSeal)]
pub fn open_seal(seed: &[u8], info: &[u8], sealed: &[u8]) -> Result<Vec<u8>, JsError> {
    Ok(hpke_seal::open(&kem_secret(seed)?, info, sealed)
        .map_err(js)?
        .to_vec())
}

/// The Ed25519 public key of a 32-byte seed.
#[cfg(feature = "crypto")]
#[wasm_bindgen(js_name = signingPublicKey)]
pub fn signing_public_key(seed: &[u8]) -> Result<Vec<u8>, JsError> {
    Ok(SigningKey::from_seed(&key(seed)?)
        .verifying_key()
        .to_bytes()
        .to_vec())
}

/// `sig_alg ‖ Ed25519 signature` (65 bytes).
#[cfg(feature = "crypto")]
#[wasm_bindgen]
pub fn sign(seed: &[u8], message: &[u8]) -> Result<Vec<u8>, JsError> {
    Ok(SigningKey::from_seed(&key(seed)?).sign(message).to_vec())
}

/// Check a signature; throws `bad_signature` or `unsupported_sig_alg`.
#[cfg(feature = "crypto")]
#[wasm_bindgen]
pub fn verify(public_key: &[u8], message: &[u8], signature: &[u8]) -> Result<(), JsError> {
    verifying(public_key)?
        .verify(message, signature)
        .map_err(js)
}

/// Sign a seal and its info (§4.7).
#[cfg(feature = "crypto")]
#[wasm_bindgen(js_name = signSeal)]
pub fn sign_seal(seed: &[u8], info: &[u8], sealed: &[u8]) -> Result<Vec<u8>, JsError> {
    let signer = SigningKey::from_seed(&key(seed)?);
    Ok(hpke_seal::sign_seal(&signer, info, sealed)
        .map_err(js)?
        .to_vec())
}

/// Check a seal's signature.
#[cfg(feature = "crypto")]
#[wasm_bindgen(js_name = verifySeal)]
pub fn verify_seal(
    public_key: &[u8],
    info: &[u8],
    sealed: &[u8],
    signature: &[u8],
) -> Result<(), JsError> {
    hpke_seal::verify_seal(&verifying(public_key)?, info, sealed, signature).map_err(js)
}

/// The `info` of a seal from the registry (§4.8). `purpose` is `envelope`,
/// `group_key`, `device_slot`, `recovery_slot`, `contact_slot`, `org_slot` or
/// `link`; `fields` is a JSON object with the fields of that entry (IDs as
/// UUID strings, numbers as numbers).
#[cfg(feature = "crypto")]
#[wasm_bindgen(js_name = sealInfo)]
pub fn seal_info(purpose: &str, fields: &str) -> Result<Vec<u8>, JsError> {
    let f: Value = serde_json::from_str(fields).map_err(|_| JsError::new("malformed"))?;
    let i = |name: &str| -> Result<Id, JsError> {
        id(f.get(name)
            .and_then(Value::as_str)
            .ok_or_else(|| JsError::new(name))?)
    };
    let n = |name: &str| {
        f.get(name)
            .and_then(Value::as_u64)
            .ok_or_else(|| JsError::new(name))
    };
    let n32 = |name: &str| -> Result<u32, JsError> {
        u32::try_from(n(name)?).map_err(|_| JsError::new(name))
    };
    Ok(match purpose {
        "envelope" => {
            let recipient_type = match n("recipient_type")? {
                1 => Principal::Account,
                2 => Principal::Group,
                _ => return Err(JsError::new("recipient_type")),
            };
            records::envelope_info(
                &i("space_id")?,
                n("epoch")?,
                recipient_type,
                &i("recipient_id")?,
                n32("recipient_key_version")?,
            )
        }
        "group_key" => records::group_key_info(
            &i("group_id")?,
            n("group_epoch")?,
            &i("user_id")?,
            n32("key_version")?,
        ),
        "device_slot" => {
            records::device_slot_info(&i("user_id")?, &i("device_id")?, n32("ark_version")?)
        }
        "recovery_slot" => {
            records::recovery_slot_info(&i("user_id")?, &i("recovery_id")?, n32("ark_version")?)
        }
        "contact_slot" => records::contact_slot_info(
            &i("user_id")?,
            &i("contact_id")?,
            n32("contact_key_version")?,
            n32("ark_version")?,
        ),
        "org_slot" => {
            records::org_slot_info(&i("user_id")?, &i("escrow_key_id")?, n32("ark_version")?)
        }
        "link" => records::link_info(&i("link_id")?, &i("node_id")?, n32("node_key_version")?),
        _ => return Err(JsError::new("unknown purpose")),
    })
}

#[cfg(feature = "crypto")]
fn wrap_context(
    kind: u8,
    child_id: &str,
    child_kv: u32,
    parent_id: &str,
    parent_kv: u32,
) -> Result<WrapContext, JsError> {
    Ok(WrapContext {
        kind: WrapKind::from_u8(kind).map_err(js)?,
        child_id: id(child_id)?,
        child_key_version: child_kv,
        parent_id: id(parent_id)?,
        parent_key_version: parent_kv,
    })
}

/// Wrap a 32-byte key (§4.6).
#[cfg(feature = "crypto")]
#[wasm_bindgen]
pub fn wrap(
    parent: &[u8],
    child: &[u8],
    kind: u8,
    child_id: &str,
    child_key_version: u32,
    parent_id: &str,
    parent_key_version: u32,
) -> Result<Vec<u8>, JsError> {
    let ctx = wrap_context(
        kind,
        child_id,
        child_key_version,
        parent_id,
        parent_key_version,
    )?;
    Ok(key_wrap::wrap(&key(parent)?, &key(child)?, &ctx)
        .map_err(js)?
        .to_vec())
}

/// Open a wrap.
#[cfg(feature = "crypto")]
#[wasm_bindgen]
pub fn unwrap(
    parent: &[u8],
    wrapped: &[u8],
    kind: u8,
    child_id: &str,
    child_key_version: u32,
    parent_id: &str,
    parent_key_version: u32,
) -> Result<Vec<u8>, JsError> {
    let ctx = wrap_context(
        kind,
        child_id,
        child_key_version,
        parent_id,
        parent_key_version,
    )?;
    Ok(key_wrap::unwrap(&key(parent)?, wrapped, &ctx)
        .map_err(js)?
        .as_bytes()
        .to_vec())
}

/// The keys of a password (§11.3): Argon2id 64 MiB, then HKDF. The keys are
/// wiped from WASM memory when JS calls `free()`; the getters hand out copies.
#[cfg(feature = "crypto")]
#[wasm_bindgen]
pub struct PasswordKeys {
    auth: Key,
    slot: Key,
}

#[cfg(feature = "crypto")]
#[wasm_bindgen]
impl PasswordKeys {
    /// The login key sent to the server.
    #[wasm_bindgen(getter, js_name = authKey)]
    pub fn auth_key(&self) -> Vec<u8> {
        self.auth.as_bytes().to_vec()
    }

    /// The password-slot key. Never leaves the client.
    #[wasm_bindgen(getter, js_name = slotKey)]
    pub fn slot_key(&self) -> Vec<u8> {
        self.slot.as_bytes().to_vec()
    }
}

/// Run the password KDF.
#[cfg(feature = "crypto")]
#[wasm_bindgen(js_name = passwordKeys)]
pub fn password_keys(
    kdf_version: u8,
    password: &str,
    salt: &[u8],
) -> Result<PasswordKeys, JsError> {
    let keys = kdf::password_keys(kdf_version, password, salt).map_err(js)?;
    Ok(PasswordKeys {
        auth: keys.auth_key,
        slot: keys.slot_key,
    })
}
