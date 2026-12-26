//! The server's JSON as crate types, and back.

use irondrive_crypto::records::{PublicBundle, PublicKeys};
use irondrive_crypto::slots::{SlotKind, SlotRecord};
use irondrive_crypto::{Id, Key};
use serde_json::{json, Value};
use wasm_bindgen::prelude::*;

use crate::b64;
use crate::js;

pub(super) fn bad(field: &str) -> JsError {
    JsError::new(&format!("malformed: {field}"))
}

pub(super) fn text<'a>(v: &'a Value, field: &str) -> Result<&'a str, JsError> {
    v.get(field)
        .and_then(Value::as_str)
        .ok_or_else(|| bad(field))
}

pub(super) fn bytes(v: &Value, field: &str) -> Result<Vec<u8>, JsError> {
    b64::decode(text(v, field)?).ok_or_else(|| bad(field))
}

pub(super) fn num(v: &Value, field: &str) -> Result<u64, JsError> {
    v.get(field)
        .and_then(Value::as_u64)
        .ok_or_else(|| bad(field))
}

pub(super) fn num32(v: &Value, field: &str) -> Result<u32, JsError> {
    u32::try_from(num(v, field)?).map_err(|_| bad(field))
}

/// An ID field; `null` is the nil ID.
pub(super) fn id_field(v: &Value, field: &str) -> Result<Id, JsError> {
    match v.get(field) {
        Some(Value::Null) => Ok(Id::NIL),
        Some(Value::String(s)) => Id::parse(s).map_err(js),
        _ => Err(bad(field)),
    }
}

pub(super) fn id_json(id: &Id) -> Value {
    if id.is_nil() {
        Value::Null
    } else {
        json!(id.to_hyphenated())
    }
}

pub(super) fn parse(json_text: &str) -> Result<Value, JsError> {
    serde_json::from_str(json_text).map_err(|_| JsError::new("malformed"))
}

pub(super) fn keys_json(keys: &PublicKeys) -> Value {
    json!({
        "sig_alg": keys.sig.sig_alg(),
        "sig_pub": b64::encode(&keys.sig.to_bytes()),
        "kem_id": keys.kem.kem_id(),
        "kem_pub": b64::encode(&keys.kem.to_bytes()),
    })
}

pub(super) fn keys_from(v: &Value) -> Result<PublicKeys, JsError> {
    let sig_alg = u8::try_from(num(v, "sig_alg")?).map_err(|_| bad("sig_alg"))?;
    let kem_id = u16::try_from(num(v, "kem_id")?).map_err(|_| bad("kem_id"))?;
    PublicKeys::from_parts(
        sig_alg,
        &bytes(v, "sig_pub")?,
        kem_id,
        &bytes(v, "kem_pub")?,
    )
    .map_err(js)
}

pub(super) fn pairing_secret(v: &[u8]) -> Result<[u8; 32], JsError> {
    v.try_into().map_err(|_| JsError::new("malformed"))
}

/// A bundle from JSON, checked against its own signature.
pub(super) fn bundle_from(user_id: &Id, v: &Value) -> Result<PublicBundle, JsError> {
    let bundle = PublicBundle {
        user_id: *user_id,
        key_version: num32(v, "key_version")?,
        keys: keys_from(v)?,
        created_at: num(v, "created_at")?,
    };
    bundle.verify(&bytes(v, "signature")?).map_err(js)?;
    Ok(bundle)
}

/// A slot row from JSON.
pub(super) fn slot_from(user_id: &Id, v: &Value) -> Result<(SlotRecord, Vec<u8>), JsError> {
    let kind = u8::try_from(num(v, "kind")?).map_err(|_| bad("kind"))?;
    let record = SlotRecord {
        slot_id: id_field(v, "slot_id")?,
        user_id: *user_id,
        kind: SlotKind::from_u8(kind).map_err(js)?,
        ark_version: num32(v, "ark_version")?,
        recipient_id: id_field(v, "recipient_id")?,
        recipient_key_version: num32(v, "recipient_key_version")?,
        kem_id: u16::try_from(num(v, "kem_id")?).map_err(|_| bad("kem_id"))?,
        sealed_ark: bytes(v, "sealed_ark")?,
        created_by_device: id_field(v, "created_by_device")?,
    };
    Ok((record, bytes(v, "signature")?))
}

pub(super) fn new_id() -> Result<Id, JsError> {
    let k = Key::generate().map_err(js)?;
    let mut raw = [0u8; 16];
    raw.copy_from_slice(&k.as_bytes()[..16]);
    // A version 4 UUID, like the server's.
    raw[6] = (raw[6] & 0x0f) | 0x40;
    raw[8] = (raw[8] & 0x3f) | 0x80;
    Ok(Id::from_bytes(raw))
}
