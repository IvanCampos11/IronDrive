//! Our vectors for keys, encoders, wraps, seals, slots and KDFs.

use alloc::string::String;
use alloc::vec::Vec;

use serde_json::Value;

use super::{
    arr, ensure, field, fixed, hex, id, key, num, num32, obj, ok, opt_id, same, text, Check, Env,
};
use crate::kdf;
use crate::records::{self, Principal, PublicBundle};
use crate::seal;
use crate::slots::{self, SlotKind, SlotRecipient, SlotRecord};
use crate::wrap::{self, WrapContext, WrapKind};

pub(super) fn keys(env: &Env) -> Check<usize> {
    let file = env.get("keys.json")?;
    let mut n = 0;
    for (name, v) in obj(file, "identities")? {
        let ident = env.ident(name)?;
        same(
            "Ed25519 public key",
            &ident.keys.sig.to_bytes(),
            &hex(v, "sig_pub")?,
        )?;
        same(
            "X-Wing public key",
            &ident.keys.kem.to_bytes(),
            &hex(v, "kem_pub")?,
        )?;
        n += 2;
    }
    Ok(n)
}

fn principal(v: &Value, name: &str) -> Check<Principal> {
    match num(v, name)? {
        1 => Ok(Principal::Account),
        2 => Ok(Principal::Group),
        other => Err(alloc::format!("{name} {other}")),
    }
}

/// The encoded bytes match, and if the vector is signed, the signature too.
fn record(env: &Env, v: &Value, bytes: &[u8]) -> Check<usize> {
    same("encoding", bytes, &hex(v, "bytes")?)?;
    if field(v, "signer").is_err() {
        return Ok(1);
    }
    let signer = env.ident(text(v, "signer")?)?;
    let want = hex(v, "signature")?;
    same("signature", &signer.signing.sign(bytes), &want)?;
    ok("verify", signer.keys.sig.verify(bytes, &want))?;
    Ok(2)
}

fn bundle(env: &Env, v: &Value) -> Check<PublicBundle> {
    Ok(PublicBundle {
        user_id: id(v, "user_id")?,
        key_version: num32(v, "key_version")?,
        keys: env.ident(text(v, "keys")?)?.keys.clone(),
        created_at: num(v, "created_at")?,
    })
}

pub(super) fn encoders(env: &Env) -> Check<usize> {
    let f = env.get("encoders.json")?;
    let mut n = 0;
    for v in arr(f, "envelope_info")? {
        let b = records::envelope_info(
            &id(v, "space_id")?,
            num(v, "epoch")?,
            principal(v, "recipient_type")?,
            &id(v, "recipient_id")?,
            num32(v, "recipient_key_version")?,
        );
        n += record(env, v, &b)?;
    }
    for v in arr(f, "group_key_info")? {
        let b = records::group_key_info(
            &id(v, "group_id")?,
            num(v, "group_epoch")?,
            &id(v, "user_id")?,
            num32(v, "key_version")?,
        );
        n += record(env, v, &b)?;
    }
    for v in arr(f, "device_slot_info")? {
        n += record(
            env,
            v,
            &records::device_slot_info(
                &id(v, "user_id")?,
                &id(v, "device_id")?,
                num32(v, "ark_version")?,
            ),
        )?;
    }
    for v in arr(f, "recovery_slot_info")? {
        n += record(
            env,
            v,
            &records::recovery_slot_info(
                &id(v, "user_id")?,
                &id(v, "recovery_id")?,
                num32(v, "ark_version")?,
            ),
        )?;
    }
    for v in arr(f, "contact_slot_info")? {
        let b = records::contact_slot_info(
            &id(v, "user_id")?,
            &id(v, "contact_id")?,
            num32(v, "contact_key_version")?,
            num32(v, "ark_version")?,
        );
        n += record(env, v, &b)?;
    }
    for v in arr(f, "org_slot_info")? {
        n += record(
            env,
            v,
            &records::org_slot_info(
                &id(v, "user_id")?,
                &id(v, "escrow_key_id")?,
                num32(v, "ark_version")?,
            ),
        )?;
    }
    for v in arr(f, "link_info")? {
        n += record(
            env,
            v,
            &records::link_info(
                &id(v, "link_id")?,
                &id(v, "node_id")?,
                num32(v, "node_key_version")?,
            ),
        )?;
    }
    for v in arr(f, "bundle")? {
        n += record(env, v, &bundle(env, v)?.encode())?;
    }
    for v in arr(f, "key_continuity")? {
        let new = bundle(env, field(v, "new_bundle")?)?;
        let b = ok(
            "continuity",
            records::key_continuity(&id(v, "user_id")?, num32(v, "old_key_version")?, &new),
        )?;
        n += record(env, v, &b)?;
    }
    for v in arr(f, "device_certificate")? {
        let cert = records::DeviceCertificate {
            user_id: id(v, "user_id")?,
            device_id: id(v, "device_id")?,
            keys: env.ident(text(v, "keys")?)?.keys.clone(),
            name: String::from(text(v, "name")?),
            created_at: num(v, "created_at")?,
        };
        n += record(env, v, &ok("certificate", cert.encode())?)?;
    }
    for v in arr(f, "genesis")? {
        let g = records::Genesis {
            space_id: id(v, "space_id")?,
            owner_type: principal(v, "owner_type")?,
            owner_id: id(v, "owner_id")?,
            creator_id: id(v, "creator_id")?,
            creator_key_version: num32(v, "creator_key_version")?,
            created_at: num(v, "created_at")?,
        };
        n += record(env, v, &g.encode())?;
    }
    for v in arr(f, "version_record")? {
        let r = records::VersionRecord {
            entry_id: id(v, "entry_id")?,
            version_id: id(v, "version_id")?,
            previous_version_id: opt_id(v, "previous_version_id")?,
            ciphertext_sha256: fixed(v, "ciphertext_sha256")?,
            meta_sha256: fixed(v, "meta_sha256")?,
            device_id: id(v, "device_id")?,
            source_version_id: opt_id(v, "source_version_id")?,
        };
        n += record(env, v, &r.encode())?;
    }
    for v in arr(f, "rendition_record")? {
        let r = records::RenditionRecord {
            version_id: id(v, "version_id")?,
            rendition_id: id(v, "rendition_id")?,
            blob_sha256: fixed(v, "blob_sha256")?,
        };
        n += record(env, v, &r.encode())?;
    }
    for v in arr(f, "contact_record")? {
        let r = records::ContactRecord {
            user_id: id(v, "user_id")?,
            contact_id: id(v, "contact_id")?,
            contact_key_version: num32(v, "contact_key_version")?,
            wait_days: num32(v, "wait_days")?,
            created_at: num(v, "created_at")?,
        };
        n += record(env, v, &r.encode())?;
    }
    for v in arr(f, "contact_acceptance")? {
        let r = records::ContactAcceptance {
            user_id: id(v, "user_id")?,
            contact_id: id(v, "contact_id")?,
            accepted_at: num(v, "accepted_at")?,
        };
        n += record(env, v, &r.encode())?;
    }
    for v in arr(f, "recovery_challenge")? {
        let r = records::RecoveryChallenge {
            user_id: id(v, "user_id")?,
            recovery_id: id(v, "recovery_id")?,
            challenge: fixed(v, "challenge")?,
        };
        n += record(env, v, &r.encode())?;
    }
    ensure!(n >= 20, "only {n} encoder checks");
    Ok(n)
}

pub(super) fn wrap_kind(v: &Value) -> Check<WrapKind> {
    WrapKind::from_u8(u8::try_from(num(v, "kind")?).map_err(|_| "kind")?)
        .map_err(|_| String::from("kind"))
}

pub(super) fn wrap_context(v: &Value) -> Check<WrapContext> {
    Ok(WrapContext {
        kind: wrap_kind(v)?,
        child_id: id(v, "child_id")?,
        child_key_version: num32(v, "child_key_version")?,
        parent_id: id(v, "parent_id")?,
        parent_key_version: num32(v, "parent_key_version")?,
    })
}

pub(super) fn wraps(env: &Env) -> Check<usize> {
    let mut n = 0;
    for v in arr(env.get("wraps.json")?, "wraps")? {
        let ctx = wrap_context(v)?;
        same(
            "associated data",
            &ctx.associated_data(),
            &hex(v, "associated_data")?,
        )?;
        let (parent, child) = (key(v, "parent_key")?, key(v, "child_key")?);
        let w = ok(
            "wrap",
            wrap::wrap_derand(
                &parent,
                &child,
                &ctx,
                &fixed(v, "salt")?,
                &fixed(v, "nonce")?,
            ),
        )?;
        same("wrap", &w, &hex(v, "wrap")?)?;
        ensure!(
            ok("unwrap", wrap::unwrap(&parent, &w, &ctx))? == child,
            "unwrapped key differs"
        );
        n += 3;
    }
    Ok(n)
}

/// The info of a seal vector, built from its named fields.
fn seal_info(env: &Env, purpose: &str, f: &Value) -> Check<Vec<u8>> {
    let i = |name: &str| -> Check<crate::Id> { env.id(text(f, name)?) };
    Ok(match purpose {
        "envelope" => records::envelope_info(
            &i("space_id")?,
            num(f, "epoch")?,
            principal(f, "recipient_type")?,
            &i("recipient_id")?,
            num32(f, "recipient_key_version")?,
        ),
        "group_key" => records::group_key_info(
            &i("group_id")?,
            num(f, "group_epoch")?,
            &i("user_id")?,
            num32(f, "key_version")?,
        ),
        "device_slot" => {
            records::device_slot_info(&i("user_id")?, &i("device_id")?, num32(f, "ark_version")?)
        }
        "recovery_slot" => records::recovery_slot_info(
            &i("user_id")?,
            &i("recovery_id")?,
            num32(f, "ark_version")?,
        ),
        "contact_slot" => records::contact_slot_info(
            &i("user_id")?,
            &i("contact_id")?,
            num32(f, "contact_key_version")?,
            num32(f, "ark_version")?,
        ),
        "org_slot" => records::org_slot_info(
            &i("user_id")?,
            &i("escrow_key_id")?,
            num32(f, "ark_version")?,
        ),
        "link" => records::link_info(
            &i("link_id")?,
            &i("node_id")?,
            num32(f, "node_key_version")?,
        ),
        other => return Err(alloc::format!("unknown purpose {other}")),
    })
}

pub(super) fn seals(env: &Env) -> Check<usize> {
    let mut n = 0;
    let mut purposes = Vec::new();
    for v in arr(env.get("seals.json")?, "seals")? {
        let purpose = text(v, "purpose")?;
        let info = hex(v, "info")?;
        if purpose != "raw" {
            same(
                "info",
                &seal_info(env, purpose, field(v, "info_fields")?)?,
                &info,
            )?;
            purposes.push(purpose);
        }
        let recipient = env.ident(text(v, "recipient")?)?;
        let pt = hex(v, "plaintext")?;
        let s = ok(
            "seal",
            seal::seal_derand(&recipient.keys.kem, &info, &pt, &fixed(v, "eseed")?),
        )?;
        same("seal", &s, &hex(v, "seal")?)?;
        same(
            "opened",
            &ok("open", seal::open(&recipient.kem, &info, &s))?,
            &pt,
        )?;
        n += 3;
        if let Ok(sealer) = text(v, "sealer") {
            let sealer = env.ident(sealer)?;
            let sig = hex(v, "signature")?;
            same(
                "seal signature",
                &ok("sign", seal::sign_seal(&sealer.signing, &info, &s))?,
                &sig,
            )?;
            ok(
                "verify",
                seal::verify_seal(&sealer.keys.sig, &info, &s, &sig),
            )?;
            n += 2;
        }
    }
    ensure!(
        purposes.len() == 7,
        "not every registry entry has a seal vector"
    );
    Ok(n)
}

pub(super) fn slots(env: &Env) -> Check<usize> {
    let f = env.get("slots.json")?;
    let mut n = 0;
    for v in arr(f, "password")? {
        let out: [u8; kdf::KDF_OUTPUT_LEN] = fixed(v, "argon2id_output")?;
        let keys = kdf::password_keys_from_kdf_output(&out);
        ensure!(keys.auth_key == key(v, "auth_key")?, "auth key");
        ensure!(keys.slot_key == key(v, "slot_key")?, "slot key");
        // The full 64 MiB Argon2id only in optimised builds (tests in release, WASM).
        if !cfg!(debug_assertions) {
            let full = ok(
                "kdf",
                kdf::password_keys(
                    num(v, "kdf_version")? as u8,
                    text(v, "password")?,
                    &hex(v, "salt")?,
                ),
            )?;
            ensure!(
                full.auth_key == keys.auth_key && full.slot_key == keys.slot_key,
                "Argon2id output"
            );
            n += 1;
        }
        let (user, slot, ark_version) = (
            id(v, "user_id")?,
            id(v, "slot_id")?,
            num32(v, "ark_version")?,
        );
        let ark = key(v, "ark")?;
        let ctx = slots::password_slot_context(&user, &slot, ark_version);
        let w = ok(
            "wrap",
            wrap::wrap_derand(
                &keys.slot_key,
                &ark,
                &ctx,
                &fixed(v, "wrap_salt")?,
                &fixed(v, "wrap_nonce")?,
            ),
        )?;
        same("password slot", &w, &hex(v, "wrapped")?)?;
        ensure!(
            ok(
                "open",
                slots::open_password_slot(&keys.slot_key, &user, &slot, ark_version, &w)
            )? == ark,
            "ARK"
        );
        n += 4;
    }
    for v in arr(f, "records")? {
        let rec = SlotRecord {
            slot_id: id(v, "slot_id")?,
            user_id: id(v, "user_id")?,
            kind: SlotKind::from_u8(num(v, "kind")? as u8).map_err(|_| "kind")?,
            ark_version: num32(v, "ark_version")?,
            recipient_id: id(v, "recipient_id")?,
            recipient_key_version: num32(v, "recipient_key_version")?,
            kem_id: u16::try_from(num(v, "kem_id")?).map_err(|_| "kem_id")?,
            sealed_ark: hex(v, "sealed_ark")?,
            created_by_device: id(v, "created_by_device")?,
        };
        ok("shape", rec.check_shape())?;
        n += record(env, v, &ok("encode", rec.encode())?)?;
    }
    let d = field(f, "device_slot")?;
    let device = env.ident(text(d, "recipient")?)?;
    let recipient = SlotRecipient::Device {
        device_id: id(d, "device_id")?,
    };
    let (user, v, ark) = (id(d, "user_id")?, num32(d, "ark_version")?, key(d, "ark")?);
    let s = ok(
        "seal",
        slots::seal_slot_derand(
            &device.keys.kem,
            &recipient,
            &user,
            v,
            &ark,
            &fixed(d, "eseed")?,
        ),
    )?;
    same("device slot", &s, &hex(d, "sealed")?)?;
    ensure!(
        ok(
            "open",
            slots::open_slot(&device.kem, &recipient, &user, v, &s)
        )? == ark,
        "ARK"
    );
    Ok(n + 2)
}

pub(super) fn kdf(env: &Env) -> Check<usize> {
    let mut n = 0;
    for v in arr(env.get("kdf.json")?, "subkeys")? {
        let vk = key(v, "vk")?;
        ensure!(
            kdf::content_key(&vk, &fixed(v, "nonce_seed")?) == key(v, "content_key")?,
            "content key"
        );
        ensure!(
            kdf::metadata_key(&vk, &fixed(v, "meta_salt")?) == key(v, "metadata_key")?,
            "metadata key"
        );
        ensure!(
            kdf::commitment_key(&vk) == key(v, "commitment_key")?,
            "commitment key"
        );
        n += 3;
    }
    Ok(n)
}
