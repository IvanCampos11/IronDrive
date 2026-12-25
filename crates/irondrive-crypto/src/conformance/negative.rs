//! Negative vectors (§19.2): each input must be refused with the expected
//! error code.

use alloc::vec::Vec;

use serde_json::Value;
use sha2::{Digest, Sha256};

use super::files::{blob_vector, build, tree_key};
use super::primitives::wrap_context;
use super::{arr, ensure, fails, field, hex, id, key, num, num32, ok, opt_id, text, Check, Env};
use crate::check::{check_blob, BlobKind, Expected};
use crate::format::reader::{decrypt, open, BlobRef, StreamDecryptor};
use crate::keys::Key;
use crate::meta::decrypt_metadata;
use crate::names::{decrypt_name, NameContext};
use crate::recovery::RecoveryKey;
use crate::seal::{self, KemPublicKey};
use crate::sign::VerifyingKey;
use crate::wrap::{unwrap, WrapKind};

pub(super) fn all(env: &Env) -> Check<usize> {
    let f = env.get("negative.json")?;
    let mut n = 0;
    n += ide1(env, f)?;
    n += check(env, f)?;
    n += seals(env, f)?;
    n += small(env, f)?;
    Ok(n)
}

/// A base blob with `edits`, `truncate` and `append` applied.
fn edited(env: &Env, v: &Value) -> Check<Vec<u8>> {
    let mut blob = base_blob(env, text(v, "base")?)?;
    apply(&mut blob, v)?;
    Ok(blob)
}

fn base_blob(env: &Env, name: &str) -> Check<Vec<u8>> {
    match hex(blob_vector(env, name)?, "blob") {
        Ok(blob) => Ok(blob),
        Err(_) => Ok(build(env, name)?.blob),
    }
}

fn apply(bytes: &mut Vec<u8>, v: &Value) -> Check {
    if let Ok(edits) = arr(v, "edits") {
        for e in edits {
            let at = num(e, "offset")? as usize;
            ensure!(at < bytes.len(), "edit past the end");
            bytes[at] ^= num(e, "xor")? as u8;
        }
    }
    if let Ok(cut) = num(v, "truncate") {
        let cut = cut as usize;
        ensure!(cut <= bytes.len(), "truncate past the start");
        bytes.truncate(bytes.len() - cut);
    }
    if let Ok(extra) = hex(v, "append") {
        bytes.extend_from_slice(&extra);
    }
    Ok(())
}

/// What a reader asks for: the base blob's IDs, with `want` overrides.
fn want(env: &Env, v: &Value) -> Check<BlobRef> {
    let mut want = build(env, text(v, "base")?)?.want;
    if let Ok(w) = field(v, "want") {
        if let Ok(x) = id(w, "entry_id") {
            want.entry_id = x;
        }
        if let Ok(x) = id(w, "version_id") {
            want.version_id = x;
        }
        if w.get("rendition_id").is_some() {
            want.rendition_id = opt_id(w, "rendition_id")?;
        }
    }
    Ok(want)
}

fn chunk(blob: &[u8], header_len: usize, shift: u8, index: usize) -> Vec<u8> {
    let full = (1usize << shift) + 16;
    let start = (header_len + index * full).min(blob.len());
    blob[start..(start + full).min(blob.len())].to_vec()
}

fn ide1(env: &Env, f: &Value) -> Check<usize> {
    let mut n = 0;
    for v in arr(f, "ide1")? {
        let blob = edited(env, v)?;
        let k = match text(v, "key")? {
            "other" => Key::from_bytes([0x42; 32]),
            name => tree_key(env, name)?,
        };
        fails(
            text(v, "name")?,
            decrypt(&blob, &k, &want(env, v)?),
            text(v, "expect")?,
        )?;
        n += 1;
    }
    for v in arr(f, "ide1_chunks")? {
        let base = build(env, text(v, "base")?)?;
        let h = base.header.len();
        let mut blob = base.blob[..h].to_vec();
        for c in arr(v, "chunks")? {
            let c = c.as_array().ok_or("chunk ref")?;
            let from = build(env, c[0].as_str().ok_or("chunk blob")?)?;
            let index = c[1].as_u64().ok_or("chunk index")? as usize;
            blob.extend_from_slice(&chunk(&from.blob, h, from.header.chunk_shift(), index));
        }
        fails(
            text(v, "name")?,
            decrypt(&blob, &base.key, &base.want),
            text(v, "expect")?,
        )?;
        n += 1;
    }
    for v in arr(f, "ide1_stream")? {
        let base = build(env, text(v, "base")?)?;
        let h = base.header.len();
        let mut stream =
            StreamDecryptor::new(ok("open", open(&base.header, &base.key, &base.want))?);
        let mut failed = None;
        for p in arr(v, "push")? {
            let p = p.as_array().ok_or("push")?;
            let index = p[0].as_u64().ok_or("index")? as usize;
            let last = p[1].as_bool().ok_or("last")?;
            if let Err(e) = stream.push(
                &chunk(&base.blob, h, base.header.chunk_shift(), index),
                last,
            ) {
                failed = Some(e);
                break;
            }
        }
        let name = text(v, "name")?;
        match (text(v, "expect_push"), failed) {
            (Ok(code), Some(e)) => ensure!(
                e.code() == code,
                "{name}: got {}, expected {code}",
                e.code()
            ),
            (Ok(code), None) => return Err(alloc::format!("{name}: accepted, expected {code}")),
            (Err(_), Some(e)) => {
                return Err(alloc::format!("{name}: push failed with {}", e.code()))
            }
            (Err(_), None) => fails(name, stream.finish(), text(v, "expect_finish")?)?,
        }
        n += 1;
    }
    let crafted = BlobRef::content(id(env.get("ide1.json")?, "entry_id")?, env.id("version")?);
    for v in arr(f, "ide1_crafted")? {
        let k = tree_key(env, text(v, "key")?)?;
        fails(
            text(v, "name")?,
            decrypt(&hex(v, "blob")?, &k, &crafted),
            text(v, "expect")?,
        )?;
        n += 1;
    }
    Ok(n)
}

fn check(env: &Env, f: &Value) -> Check<usize> {
    let entry = id(env.get("ide1.json")?, "entry_id")?;
    let mut n = 0;
    for v in arr(f, "check")? {
        let base_name = text(v, "base")?;
        let base = build(env, base_name)?;
        let blob = edited(env, v)?;
        let o = field(v, "expected")?;
        let rendition_id = match id(o, "rendition_id") {
            Ok(x) => x,
            Err(_) => match base.want.rendition_id {
                Some(x) => x,
                None => env.id("rendition")?,
            },
        };
        let other_chain;
        let kind = if let Ok(name) = text(o, "rendition_of") {
            other_chain = build(env, name)?.header;
            BlobKind::Rendition {
                version_wrap: &other_chain.chain()[0],
                rendition_id,
            }
        } else if text(o, "kind") == Ok("content") || !base.header.is_rendition() {
            BlobKind::Content
        } else {
            BlobKind::Rendition {
                version_wrap: &base.header.chain()[1],
                rendition_id,
            }
        };
        let enc_meta = hex(o, "enc_meta").unwrap_or_else(|_| base.header.enc_meta().to_vec());
        let expected = Expected {
            entry_id: id(o, "entry_id").unwrap_or(entry),
            version_id: id(o, "version_id").unwrap_or(*base.header.version_id()),
            kind,
            enc_meta: &enc_meta,
            declared_len: num(o, "declared_len").unwrap_or(blob.len() as u64),
            content_digest: match hex(o, "content_digest") {
                Ok(d) => d.try_into().map_err(|_| "digest")?,
                Err(_) => Sha256::digest(&blob).into(),
            },
        };
        fails(
            text(v, "name")?,
            check_blob(&blob, &expected),
            text(v, "expect")?,
        )?;
        n += 1;
    }
    Ok(n)
}

fn seal_base<'a>(env: &'a Env, purpose: &str) -> Check<&'a Value> {
    arr(env.get("seals.json")?, "seals")?
        .iter()
        .find(|s| s.get("purpose").and_then(Value::as_str) == Some(purpose))
        .ok_or_else(|| alloc::format!("no seal {purpose}"))
}

fn seals(env: &Env, f: &Value) -> Check<usize> {
    let base = |purpose: &str| seal_base(env, purpose);
    let mut n = 0;
    for v in arr(f, "seals")? {
        let b = base(text(v, "base")?)?;
        let mut s = hex(b, "seal")?;
        apply(&mut s, v)?;
        let info = hex(v, "info").or_else(|_| hex(b, "info"))?;
        let who = text(v, "recipient").or_else(|_| text(b, "recipient"))?;
        fails(
            text(v, "name")?,
            seal::open_key(&env.ident(who)?.kem, &info, &s),
            text(v, "expect")?,
        )?;
        n += 1;
    }
    for v in arr(f, "seal_signatures")? {
        let b = base(text(v, "base")?)?;
        let mut sig = hex(b, "signature")?;
        apply(&mut sig, v)?;
        let info = hex(v, "info").or_else(|_| hex(b, "info"))?;
        let verifier = &env.ident(text(v, "verifier")?)?.keys.sig;
        let result = seal::verify_seal(verifier, &info, &hex(b, "seal")?, &sig);
        fails(text(v, "name")?, result, text(v, "expect")?)?;
        n += 1;
    }
    Ok(n)
}

/// Wraps, names, metadata, recovery keys and public keys.
fn small(env: &Env, f: &Value) -> Check<usize> {
    let mut n = 0;
    let wraps = arr(env.get("wraps.json")?, "wraps")?;
    for v in arr(f, "wraps")? {
        let b = wraps
            .iter()
            .find(|w| w.get("name").and_then(Value::as_str) == Some(text(v, "base").unwrap_or("")))
            .ok_or("no base wrap")?;
        let mut ctx = wrap_context(b)?;
        let mut parent = key(b, "parent_key")?;
        let set = field(v, "set")?;
        if let Ok(x) = id(set, "child_id") {
            ctx.child_id = x;
        }
        if let Ok(x) = id(set, "parent_id") {
            ctx.parent_id = x;
        }
        if let Ok(x) = num32(set, "child_key_version") {
            ctx.child_key_version = x;
        }
        if let Ok(x) = num32(set, "parent_key_version") {
            ctx.parent_key_version = x;
        }
        if let Ok(x) = num(set, "kind") {
            ctx.kind = WrapKind::from_u8(x as u8).map_err(|_| "kind")?;
        }
        if let Ok(x) = key(set, "parent_key") {
            parent = x;
        }
        fails(
            text(v, "name")?,
            unwrap(&parent, &hex(b, "wrap")?, &ctx),
            text(v, "expect")?,
        )?;
        n += 1;
    }
    for v in arr(f, "names")? {
        let ctx = NameContext {
            entry_id: id(v, "entry_id")?,
            parent_id: id(v, "parent_id")?,
            parent_key_version: num32(v, "parent_key_version")?,
        };
        let result = decrypt_name(&key(v, "folder_key")?, &ctx, &hex(v, "enc_name")?);
        fails(text(v, "name")?, result, text(v, "expect")?)?;
        n += 1;
    }
    for v in arr(f, "metadata")? {
        let rendition = v
            .get("rendition")
            .and_then(Value::as_bool)
            .ok_or("rendition")?;
        let result = decrypt_metadata(
            &key(v, "key")?,
            &id(v, "entry_id")?,
            &id(v, "version_id")?,
            &hex(v, "enc_meta")?,
            rendition,
        );
        fails(text(v, "name")?, result, text(v, "expect")?)?;
        n += 1;
    }
    for v in arr(f, "recovery")? {
        fails(
            text(v, "input")?,
            RecoveryKey::parse(text(v, "input")?).map(|_| ()),
            text(v, "expect")?,
        )?;
        n += 1;
    }
    for v in arr(f, "public_keys")? {
        let bytes = hex(v, "bytes")?;
        let result = match text(v, "kind")? {
            "kem" => KemPublicKey::from_bytes(num(v, "kem_id")? as u16, &bytes).map(|_| ()),
            _ => VerifyingKey::from_bytes(num(v, "sig_alg")? as u8, &bytes).map(|_| ()),
        };
        fails("public key", result, text(v, "expect")?)?;
        n += 1;
    }
    for v in arr(f, "signatures")? {
        let verifier = &env.ident(text(v, "verifier")?)?.keys.sig;
        let result = verifier.verify(&hex(v, "message")?, &hex(v, "signature")?);
        fails(text(v, "name")?, result, text(v, "expect")?)?;
        n += 1;
    }
    ensure!(n > 20, "too few negative vectors");
    Ok(n)
}
