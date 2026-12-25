//! Our vectors for the parts people see or type: recovery keys, safety and
//! pairing codes, names and metadata.

use alloc::vec::Vec;

use serde_json::Value;

use super::{arr, ensure, field, fixed, hex, id, key, num, num32, ok, same, text, Check, Env};
use crate::codes;
use crate::meta::{decrypt_metadata, encrypt_metadata_derand, FileMeta, Metadata, RenditionMeta};
use crate::names;
use crate::records::RecoveryChallenge;
use crate::recovery::{verify_challenge, RecoveryKey};

pub(super) fn recovery(env: &Env) -> Check<usize> {
    let f = env.get("recovery.json")?;
    let mut n = 0;
    for v in arr(f, "keys")? {
        let rk = RecoveryKey::from_secret(fixed(v, "secret")?);
        ensure!(rk.to_display().as_str() == text(v, "display")?, "display");
        let keys = ok("derive", rk.derive(&id(v, "user_id")?, &hex(v, "salt")?))?;
        ensure!(*keys.kem.seed() == key(v, "kem_seed")?, "X-Wing seed");
        same(
            "X-Wing public key",
            &keys.kem.public_key().to_bytes(),
            &hex(v, "kem_pub")?,
        )?;
        same(
            "Ed25519 public key",
            &keys.signing.verifying_key().to_bytes(),
            &hex(v, "ed25519_pub")?,
        )?;
        let stored = keys.public_keys();
        ensure!(
            ok(
                "matches",
                rk.matches(&id(v, "user_id")?, &hex(v, "salt")?, &stored)
            )?,
            "matches"
        );
        // The challenge is signed as its record, never as raw bytes.
        let c = field(v, "challenge")?;
        let challenge = RecoveryChallenge {
            user_id: id(v, "user_id")?,
            recovery_id: id(c, "recovery_id")?,
            challenge: fixed(c, "challenge")?,
        };
        same("challenge record", &challenge.encode(), &hex(c, "bytes")?)?;
        let signature = keys.sign_challenge(&challenge);
        same("challenge signature", &signature, &hex(c, "signature")?)?;
        ok(
            "verify challenge",
            verify_challenge(&stored.sig, &challenge, &signature),
        )?;
        n += 8;
    }
    for v in arr(f, "display")? {
        let rk = RecoveryKey::from_secret(fixed(v, "secret")?);
        ensure!(rk.to_display().as_str() == text(v, "display")?, "display");
        n += 1;
    }
    for v in arr(f, "parse")? {
        let rk = ok("parse", RecoveryKey::parse(text(v, "input")?))?;
        same("secret", rk.secret(), &hex(v, "secret")?)?;
        n += 1;
    }
    Ok(n)
}

pub(super) fn codes(env: &Env) -> Check<usize> {
    let f = env.get("codes.json")?;
    let mut n = 0;
    for v in arr(f, "safety_codes")? {
        let user = id(v, "user_id")?;
        let code = codes::safety_code(&user, &env.ident(text(v, "keys")?)?.keys);
        n += code_case(v, &code, &user)?;
    }
    for v in arr(f, "escrow_codes")? {
        let escrow = id(v, "escrow_key_id")?;
        let code = codes::escrow_code(&env.ident(text(v, "keys")?)?.keys.kem);
        n += code_case(v, &code, &escrow)?;
    }
    for v in arr(f, "pairing")? {
        let keys = &env.ident(text(v, "keys")?)?.keys;
        same("device keys", &keys.to_bytes(), &hex(v, "keys_bytes")?)?;
        let (r, nn): ([u8; 32], [u8; 32]) = (fixed(v, "r")?, fixed(v, "n")?);
        let c = codes::pairing_commitment(keys, &r);
        same("commitment", &c, &hex(v, "commitment")?)?;
        ensure!(
            codes::check_pairing_commitment(&c, keys, &r),
            "commitment check"
        );
        let digits = codes::pairing_digits(keys, &r, &nn);
        ensure!(u64::from(digits) == num(v, "digits")?, "digits");
        ensure!(
            codes::format_pairing_digits(digits) == text(v, "display")?,
            "digits display"
        );
        let pairing = id(v, "pairing_id")?;
        let qr = codes::pairing_qr_payload(&pairing, keys);
        same("pairing QR", &qr, &hex(v, "qr")?)?;
        ensure!(codes::check_pairing_qr(&qr, &pairing, keys), "QR check");
        n += 6;
    }
    Ok(n)
}

fn code_case(v: &Value, code: &codes::SafetyCode, qr_id: &crate::Id) -> Check<usize> {
    same("hash", code.hash(), &hex(v, "hash")?)?;
    ensure!(code.to_display() == text(v, "display")?, "display");
    if let Ok(groups) = arr(v, "groups") {
        let want: Vec<u64> = groups.iter().filter_map(Value::as_u64).collect();
        let got: Vec<u64> = code.groups().iter().map(|&g| u64::from(g)).collect();
        ensure!(got == want, "groups");
    }
    let qr = code.qr_payload(qr_id);
    same("QR payload", &qr, &hex(v, "qr")?)?;
    ensure!(code.matches_qr(qr_id, &qr), "QR match");
    Ok(4)
}

pub(super) fn names(env: &Env) -> Check<usize> {
    let f = env.get("names.json")?;
    let mut n = 0;
    for v in arr(f, "encrypt")? {
        let nfc = ok("normalize", names::normalize_name(text(v, "name")?))?;
        ensure!(nfc == text(v, "nfc")?, "NFC form");
        let k = key(v, "folder_key")?;
        let ctx = names::NameContext {
            entry_id: id(v, "entry_id")?,
            parent_id: id(v, "parent_id")?,
            parent_key_version: num32(v, "parent_key_version")?,
        };
        let enc = ok(
            "encrypt",
            names::encrypt_name_derand(
                &k,
                &ctx,
                text(v, "name")?,
                &fixed(v, "salt")?,
                &fixed(v, "nonce")?,
            ),
        )?;
        same("enc_name", &enc, &hex(v, "enc_name")?)?;
        ensure!(
            ok("decrypt", names::decrypt_name(&k, &ctx, &enc))? == nfc,
            "decrypted name"
        );
        n += 3;
    }
    let m = field(f, "macs")?;
    let mac_key = names::name_mac_key(&key(m, "first_folder_key")?);
    ensure!(mac_key == key(m, "name_mac_key")?, "name MAC key");
    for v in arr(m, "names")? {
        let mac = ok("mac", names::name_mac(&mac_key, text(v, "name")?))?;
        same("name MAC", &mac, &hex(v, "mac")?)?;
        n += 1;
    }
    for v in arr(f, "invalid")? {
        let name = v.as_str().ok_or("invalid name")?;
        super::fails("invalid name", names::normalize_name(name), "invalid_name")?;
        n += 1;
    }
    Ok(n + 1)
}

pub(super) fn metadata(env: &Env) -> Check<usize> {
    let f = env.get("metadata.json")?;
    let mut n = 0;
    for v in arr(f, "encrypt")? {
        let fields = field(v, "fields")?.clone();
        let rendition = text(v, "kind")? == "rendition";
        let meta = if rendition {
            Metadata::Rendition(
                serde_json::from_value::<RenditionMeta>(fields)
                    .map_err(|e| alloc::format!("{e}"))?,
            )
        } else {
            Metadata::File(
                serde_json::from_value::<FileMeta>(fields).map_err(|e| alloc::format!("{e}"))?,
            )
        };
        let json = ok("json", meta.to_json())?;
        same("canonical JSON", &json, text(v, "json")?.as_bytes())?;
        ensure!(
            ok("parse", Metadata::from_json(&json, rendition))? == meta,
            "parsed metadata"
        );
        let (k, e, ver) = (key(v, "key")?, id(v, "entry_id")?, id(v, "version_id")?);
        let enc = ok(
            "encrypt",
            encrypt_metadata_derand(&k, &e, &ver, &meta, &fixed(v, "salt")?),
        )?;
        same("enc_meta", &enc, &hex(v, "enc_meta")?)?;
        ensure!(
            ok("decrypt", decrypt_metadata(&k, &e, &ver, &enc, rendition))? == meta,
            "decrypted metadata"
        );
        n += 4;
    }
    for v in arr(f, "non_canonical")? {
        let json = v.as_str().ok_or("not a string")?;
        super::fails(
            json,
            Metadata::from_json(json.as_bytes(), false),
            "invalid_metadata",
        )?;
        n += 1;
    }
    Ok(n)
}
