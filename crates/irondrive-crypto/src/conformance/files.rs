//! `IDE1` vectors: rebuild every blob with the writer, compare the bytes,
//! open it through its key chain from the space root, decrypt it, and run
//! the server checks on it.

use alloc::vec::Vec;

use serde_json::Value;
use sha2::{Digest, Sha256};

use super::{arr, ensure, field, flag, hex, id, key, num, ok, same, text, Check, Env};
use crate::check::{check_blob, BlobKind, Expected};
use crate::format::header::Header;
use crate::format::reader::{decrypt, unwrap_chain};
use crate::format::writer::{encrypt_derand, FileParams};
use crate::keys::Key;
use crate::meta::Metadata;

/// Plaintext byte `i` of every vector file.
pub(super) fn plaintext(len: usize) -> Vec<u8> {
    (0..len).map(|i| (i * 31 + 7) as u8).collect()
}

/// A blob from `ide1.json`, rebuilt with the writer, and its key.
pub(super) struct Built {
    pub blob: Vec<u8>,
    pub key: Key,
    pub header: Header,
}

pub(super) fn blob_vector<'a>(env: &'a Env, name: &str) -> Check<&'a Value> {
    arr(env.get("ide1.json")?, "blobs")?
        .iter()
        .find(|b| b.get("name").and_then(Value::as_str) == Some(name))
        .ok_or_else(|| alloc::format!("no blob {name}"))
}

pub(super) fn tree_key(env: &Env, name: &str) -> Check<Key> {
    key(field(env.get("ide1.json")?, "tree")?, name)
}

pub(super) fn build(env: &Env, name: &str) -> Check<Built> {
    let v = blob_vector(env, name)?;
    let k = tree_key(env, text(v, "key")?)?;
    let header = ok("header", Header::parse(&hex(v, "header")?))?;
    let rendition = flag(v, "rendition")?;
    let meta = ok(
        "metadata",
        Metadata::from_json(text(v, "metadata")?.as_bytes(), rendition),
    )?;
    let mut pt = plaintext(num(v, "plaintext_len")? as usize);
    pt.resize(pt.len() + num(v, "padding_len")? as usize, 0);
    let params = FileParams {
        entry_id: *header.entry_id(),
        version_id: *header.version_id(),
        chunk_shift: header.chunk_shift(),
        chain: header.chain(),
        metadata: &meta,
    };
    let blob = ok(
        "encrypt",
        encrypt_derand(&k, &params, &pt, header.nonce_seed()),
    )?;
    Ok(Built {
        blob,
        key: k,
        header,
    })
}

pub(super) fn ide1(env: &Env) -> Check<usize> {
    let f = env.get("ide1.json")?;
    let root = tree_key(env, "root")?;
    let entry = id(f, "entry_id")?;
    let mut n = 0;
    for v in arr(f, "blobs")? {
        let name = text(v, "name")?;
        let b = build(env, name)?;
        let want_header = hex(v, "header")?;
        same("header", &b.blob[..want_header.len()], &want_header)?;
        ensure!(
            b.blob.len() as u64 == num(v, "blob_len")?,
            "{name}: blob length"
        );
        let digest: [u8; 32] = Sha256::digest(&b.blob).into();
        same("blob SHA-256", &digest, &hex(v, "blob_sha256")?)?;
        if let Ok(full) = hex(v, "blob") {
            same("blob", &b.blob, &full)?;
        }
        // The space root key alone opens it through the chain.
        ensure!(
            ok("unwrap chain", unwrap_chain(b.header.chain(), &root))? == b.key,
            "{name}: chain key"
        );
        let (meta, out) = ok("decrypt", decrypt(&b.blob, &b.key))?;
        let size = match meta.size() {
            Some(size) => size as usize,
            None => num(v, "plaintext_len")? as usize,
        };
        same("plaintext", &out, &plaintext(size))?;
        let rendition = flag(v, "rendition")?;
        let kind = if rendition {
            BlobKind::Rendition {
                version_wrap: &b.header.chain()[1],
            }
        } else {
            BlobKind::Content
        };
        let expected = Expected {
            entry_id: entry,
            version_id: id(v, "version_id")?,
            kind,
            enc_meta: b.header.enc_meta(),
            content_digest: digest,
        };
        let checked = ok("server check", check_blob(&b.blob, &expected))?;
        ensure!(checked.chunks == num(v, "chunks")?, "{name}: chunk count");
        n += 6;
    }
    ensure!(n > 0, "no blobs");
    Ok(n)
}
