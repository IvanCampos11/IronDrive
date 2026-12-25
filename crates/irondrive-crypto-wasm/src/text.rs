//! Names, metadata, recovery keys and codes.

use irondrive_crypto::codes;
use irondrive_crypto::meta::{self, FileMeta, Metadata, RenditionMeta};
use irondrive_crypto::names::{self, NameContext};
use irondrive_crypto::recovery::RecoveryKey;
use wasm_bindgen::prelude::*;

use crate::{id, js, key, public_keys};

fn name_context(
    entry_id: &str,
    parent_id: &str,
    parent_key_version: u32,
) -> Result<NameContext, JsError> {
    Ok(NameContext {
        entry_id: id(entry_id)?,
        parent_id: id(parent_id)?,
        parent_key_version,
    })
}

/// Encrypt a name under a folder key version (§6.1). The name is normalised
/// to NFC first; names that aren't allowed throw `invalid_name`.
#[wasm_bindgen(js_name = encryptName)]
pub fn encrypt_name(
    folder_key: &[u8],
    entry_id: &str,
    parent_id: &str,
    parent_key_version: u32,
    name: &str,
) -> Result<Vec<u8>, JsError> {
    let ctx = name_context(entry_id, parent_id, parent_key_version)?;
    names::encrypt_name(&key(folder_key)?, &ctx, name).map_err(js)
}

/// Decrypt a name.
#[wasm_bindgen(js_name = decryptName)]
pub fn decrypt_name(
    folder_key: &[u8],
    entry_id: &str,
    parent_id: &str,
    parent_key_version: u32,
    enc_name: &[u8],
) -> Result<String, JsError> {
    let ctx = name_context(entry_id, parent_id, parent_key_version)?;
    names::decrypt_name(&key(folder_key)?, &ctx, enc_name).map_err(js)
}

/// The NFC form of a name, or `invalid_name`.
#[wasm_bindgen(js_name = normalizeName)]
pub fn normalize_name(name: &str) -> Result<String, JsError> {
    names::normalize_name(name).map_err(js)
}

/// The name-MAC key of a folder, from its first key version (§6.2).
#[wasm_bindgen(js_name = nameMacKey)]
pub fn name_mac_key(first_folder_key: &[u8]) -> Result<Vec<u8>, JsError> {
    Ok(names::name_mac_key(&key(first_folder_key)?)
        .as_bytes()
        .to_vec())
}

/// The name MAC the server checks for uniqueness.
#[wasm_bindgen(js_name = nameMac)]
pub fn name_mac(name_mac_key: &[u8], name: &str) -> Result<Vec<u8>, JsError> {
    Ok(names::name_mac(&key(name_mac_key)?, name)
        .map_err(js)?
        .to_vec())
}

/// Metadata from JSON in any field order.
pub(crate) fn metadata_from_json(json: &str, rendition: bool) -> Result<Metadata, JsError> {
    let bad = |_| JsError::new("invalid_metadata");
    let meta = if rendition {
        Metadata::Rendition(serde_json::from_str::<RenditionMeta>(json).map_err(bad)?)
    } else {
        Metadata::File(serde_json::from_str::<FileMeta>(json).map_err(bad)?)
    };
    meta.check().map_err(js)?;
    Ok(meta)
}

/// Encrypt metadata (§6.3) under the metadata key of `key` (the version key,
/// or the rendition key).
#[wasm_bindgen(js_name = encryptMetadata)]
pub fn encrypt_metadata(
    key_bytes: &[u8],
    entry_id: &str,
    version_id: &str,
    json: &str,
    rendition: bool,
) -> Result<Vec<u8>, JsError> {
    let m = metadata_from_json(json, rendition)?;
    meta::encrypt_metadata(&key(key_bytes)?, &id(entry_id)?, &id(version_id)?, &m).map_err(js)
}

/// Decrypt metadata; returns canonical JSON.
#[wasm_bindgen(js_name = decryptMetadata)]
pub fn decrypt_metadata(
    key_bytes: &[u8],
    entry_id: &str,
    version_id: &str,
    enc_meta: &[u8],
    rendition: bool,
) -> Result<String, JsError> {
    let m = meta::decrypt_metadata(
        &key(key_bytes)?,
        &id(entry_id)?,
        &id(version_id)?,
        enc_meta,
        rendition,
    )
    .map_err(js)?;
    String::from_utf8(m.to_json().map_err(js)?).map_err(|_| JsError::new("invalid_metadata"))
}

/// A new recovery key, in its printed form (§11.1).
#[wasm_bindgen(js_name = generateRecoveryKey)]
pub fn generate_recovery_key() -> Result<String, JsError> {
    Ok(RecoveryKey::generate()
        .map_err(js)?
        .to_display()
        .to_string())
}

/// Read a typed recovery key; returns the clean printed form, or throws
/// `recovery_key_typo`.
#[wasm_bindgen(js_name = parseRecoveryKey)]
pub fn parse_recovery_key(typed: &str) -> Result<String, JsError> {
    Ok(RecoveryKey::parse(typed)
        .map_err(js)?
        .to_display()
        .to_string())
}

/// The public keys a recovery key gives for an account and row salt:
/// `sig_alg ‖ sig_pub ‖ kem_id ‖ kem_pub` (1251 bytes).
#[wasm_bindgen(js_name = recoveryPublicKeys)]
pub fn recovery_public_keys(typed: &str, user_id: &str, salt: &[u8]) -> Result<Vec<u8>, JsError> {
    let rk = RecoveryKey::parse(typed).map_err(js)?;
    Ok(rk
        .derive(&id(user_id)?, salt)
        .map_err(js)?
        .public_keys()
        .to_bytes())
}

/// The safety code of an account's keys, as shown: 12 groups of four digits.
#[wasm_bindgen(js_name = safetyCode)]
pub fn safety_code(user_id: &str, sig_pub: &[u8], kem_pub: &[u8]) -> Result<String, JsError> {
    Ok(codes::safety_code(&id(user_id)?, &public_keys(sig_pub, kem_pub)?).to_display())
}

/// The pairing commitment a new device posts first (§11.2).
#[wasm_bindgen(js_name = pairingCommitment)]
pub fn pairing_commitment(sig_pub: &[u8], kem_pub: &[u8], r: &[u8]) -> Result<Vec<u8>, JsError> {
    let r: [u8; 32] = r.try_into().map_err(|_| JsError::new("malformed"))?;
    Ok(codes::pairing_commitment(&public_keys(sig_pub, kem_pub)?, &r).to_vec())
}

/// The six pairing digits, zero-padded.
#[wasm_bindgen(js_name = pairingDigits)]
pub fn pairing_digits(
    sig_pub: &[u8],
    kem_pub: &[u8],
    r: &[u8],
    n: &[u8],
) -> Result<String, JsError> {
    let r: [u8; 32] = r.try_into().map_err(|_| JsError::new("malformed"))?;
    let n: [u8; 32] = n.try_into().map_err(|_| JsError::new("malformed"))?;
    let digits = codes::pairing_digits(&public_keys(sig_pub, kem_pub)?, &r, &n);
    Ok(codes::format_pairing_digits(digits))
}
