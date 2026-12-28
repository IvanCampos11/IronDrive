//! The E2EE library inside the vault (e2ee.md §4.3, §5, §6, §7).
//!
//! The vault opens the library's root key with the ARK and keeps every
//! folder and file key it opens in a cache, with the chain record it came
//! from (the same bytes the server stores). Its methods take the server's
//! JSON and return names, metadata, new records and signatures. The only
//! secret that leaves it is a version's *content key*, which the page hands
//! to one upload Worker or to the Service Worker for one download; it opens
//! that one version's chunks and nothing else (§12.2.1).

use std::collections::HashMap;

use irondrive_crypto::format::chain::{ChainKind, ChainRecord, CHAIN_RECORD_LEN, CHAIN_WRAP_LEN};
use irondrive_crypto::meta::Metadata;
use irondrive_crypto::names::{self, NameContext};
use irondrive_crypto::wrap::{unwrap, wrap};
use irondrive_crypto::{Id, Key};
use serde_json::{json, Value};
use wasm_bindgen::prelude::*;

use crate::b64;

mod api;

/// Errors inside the drive are the crate's codes; they become `JsError`s
/// only at the boundary (a `JsError` exists only in a browser).
type R<T> = Result<T, &'static str>;

fn je(code: &'static str) -> JsError {
    JsError::new(code)
}

fn code(e: irondrive_crypto::Error) -> &'static str {
    e.code()
}

fn text<'a>(v: &'a Value, field: &str) -> R<&'a str> {
    v.get(field).and_then(Value::as_str).ok_or("malformed")
}

fn bytes(v: &Value, field: &str) -> R<Vec<u8>> {
    b64::decode(text(v, field)?).ok_or("malformed")
}

fn num(v: &Value, field: &str) -> R<u64> {
    v.get(field).and_then(Value::as_u64).ok_or("malformed")
}

fn num32(v: &Value, field: &str) -> R<u32> {
    u32::try_from(num(v, field)?).map_err(|_| "malformed")
}

fn id_field(v: &Value, field: &str) -> R<Id> {
    Id::parse(text(v, field)?).map_err(code)
}

fn parse(json_text: &str) -> R<Value> {
    serde_json::from_str(json_text).map_err(|_| "malformed")
}

/// A random version 4 UUID, like the server's.
fn new_id() -> R<Id> {
    let k = Key::generate().map_err(code)?;
    let mut raw = [0u8; 16];
    raw.copy_from_slice(&k.as_bytes()[..16]);
    raw[6] = (raw[6] & 0x0f) | 0x40;
    raw[8] = (raw[8] & 0x3f) | 0x80;
    Ok(Id::from_bytes(raw))
}

/// A key version the vault opened.
struct Opened {
    key: Key,
    record: [u8; CHAIN_RECORD_LEN],
}

/// The open library and its keys.
#[derive(Default)]
pub(super) struct Drive {
    library: Option<(Id, u32)>,
    keys: HashMap<(Id, u32), Opened>,
    latest: HashMap<Id, u32>,
}

fn record_with_wrap(
    kind: ChainKind,
    child: (&Key, Id, u32),
    parent: (&Key, Id, u32),
) -> R<ChainRecord> {
    let mut r = ChainRecord {
        kind,
        child_id: child.1,
        child_key_version: child.2,
        parent_id: parent.1,
        parent_key_version: parent.2,
        wrap: [0; CHAIN_WRAP_LEN],
    };
    r.wrap = wrap(parent.0, child.0, &r.context()).map_err(code)?;
    Ok(r)
}

fn record_from(text_b64: &str) -> R<ChainRecord> {
    let raw = b64::decode(text_b64).ok_or("malformed")?;
    ChainRecord::parse(&raw).map_err(code)
}

fn sha256(data: &[u8]) -> [u8; 32] {
    use sha2::Digest;
    sha2::Sha256::digest(data).into()
}

fn hex32(text: &str) -> R<[u8; 32]> {
    let t = text.as_bytes();
    if t.len() != 64 {
        return Err("malformed");
    }
    let mut out = [0u8; 32];
    for (i, pair) in t.chunks(2).enumerate() {
        let s = core::str::from_utf8(pair).map_err(|_| "malformed")?;
        out[i] = u8::from_str_radix(s, 16).map_err(|_| "malformed")?;
    }
    Ok(out)
}

fn opt_id(v: &Value, field: &str) -> R<Option<Id>> {
    match v.get(field) {
        None | Some(Value::Null) => Ok(None),
        Some(_) => Ok(Some(id_field(v, field)?)),
    }
}

impl Drive {
    fn library(&self) -> R<(Id, u32)> {
        self.library.ok_or("no_library")
    }

    /// The current key version of `node`: the library's epoch for the root,
    /// otherwise the newest one opened.
    fn current(&self, node: &Id) -> R<(u32, &Opened)> {
        let (lib, epoch) = self.library()?;
        let version = if *node == lib {
            epoch
        } else {
            *self.latest.get(node).ok_or("key_unknown")?
        };
        let opened = self.keys.get(&(*node, version)).ok_or("key_unknown")?;
        Ok((version, opened))
    }

    /// The key of `node` at `version`, for opening (unwrapping a record or
    /// a name made under it). A move wraps the same key again as the next
    /// version, so if that version isn't open (its old parent wasn't
    /// listed), the newest open one is tried: every use is an AEAD whose
    /// associated data names the version, so a wrong key fails closed.
    /// Writes use [`Drive::current`], which never falls back.
    fn key(&self, node: &Id, version: u32) -> R<&Key> {
        if let Some(o) = self.keys.get(&(*node, version)) {
            return Ok(&o.key);
        }
        let newest = self.latest.get(node).ok_or("key_unknown")?;
        self.keys
            .get(&(*node, *newest))
            .map(|o| &o.key)
            .ok_or("key_unknown")
    }

    fn keep(&mut self, node: Id, version: u32, key: Key, record: &ChainRecord) {
        self.keys.insert(
            (node, version),
            Opened {
                key,
                record: record.to_bytes(),
            },
        );
        let latest = self.latest.entry(node).or_insert(version);
        if version > *latest {
            *latest = version;
        }
    }

    /// Open one key record whose parent key is open.
    fn open_record(&mut self, record: &ChainRecord) -> R<()> {
        if record.kind != ChainKind::NodeKey {
            return Err("malformed");
        }
        let parent = self.key(&record.parent_id, record.parent_key_version)?;
        let key = unwrap(parent, &record.wrap, &record.context()).map_err(code)?;
        self.keep(record.child_id, record.child_key_version, key, record);
        Ok(())
    }

    /// The name MAC key of a folder: from its first key version (§6.2).
    /// Moves wrap the same key again, so any version gives the same one if
    /// the first isn't open.
    fn name_mac_key(&self, folder: &Id) -> R<Key> {
        let first = self
            .keys
            .iter()
            .filter(|((n, _), _)| n == folder)
            .min_by_key(|((_, v), _)| *v)
            .map(|(_, o)| &o.key)
            .ok_or("key_unknown")?;
        Ok(names::name_mac_key(first))
    }

    fn seal_name(&self, entry: &Id, parent: &Id, name: &str) -> R<Value> {
        let (version, opened) = self.current(parent)?;
        let ctx = NameContext {
            entry_id: *entry,
            parent_id: *parent,
            parent_key_version: version,
        };
        let enc = names::encrypt_name(&opened.key, &ctx, name).map_err(code)?;
        let mac = names::name_mac(&self.name_mac_key(parent)?, name).map_err(code)?;
        Ok(json!({
            "enc_name": b64::encode(&enc),
            "name_key_version": version,
            "name_mac": b64::encode(&mac),
        }))
    }

    /// The chain from `node` at `version` up to the root: each record's
    /// parent is the next record's child.
    fn chain_from(&self, node: Id, version: u32) -> R<Vec<ChainRecord>> {
        let (lib, _) = self.library()?;
        let mut out = Vec::new();
        let (mut node, mut version) = (node, version);
        while node != lib {
            if out.len() > 64 {
                return Err("malformed");
            }
            let opened = self.keys.get(&(node, version)).ok_or("key_unknown")?;
            let record = ChainRecord::parse(&opened.record).map_err(code)?;
            node = record.parent_id;
            version = record.parent_key_version;
            out.push(record);
        }
        Ok(out)
    }

    /// The version key of a version (its kind 1 record under the file key).
    fn version_key(&self, entry: &Id, version: &Value) -> R<Key> {
        let record = record_from(text(version, "key_record")?)?;
        let version_id = id_field(version, "id")?;
        if record.kind != ChainKind::VersionKey
            || record.child_id != version_id
            || record.parent_id != *entry
        {
            return Err("malformed");
        }
        let file_key = self.key(entry, record.parent_key_version)?;
        unwrap(file_key, &record.wrap, &record.context()).map_err(code)
    }

    /// The IDs a version's blob header carries: the source's for a copy.
    fn blob_ids(entry: &Id, version: &Value) -> R<(Id, Id)> {
        match opt_id(version, "source_version_id")? {
            Some(source) => Ok((id_field(version, "source_entry_id")?, source)),
            None => Ok((*entry, id_field(version, "id")?)),
        }
    }
}

fn file_meta(meta: &Metadata) -> Value {
    match meta {
        Metadata::File(f) => json!({
            "name": f.name, "size": f.size, "mime": f.mime, "mtime": f.mtime,
            "sha256": b64::encode(&f.sha256),
        }),
        Metadata::Rendition(_) => Value::Null,
    }
}
