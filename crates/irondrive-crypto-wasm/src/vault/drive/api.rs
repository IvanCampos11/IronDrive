//! The vault's methods for the E2EE library: the internal ones return the
//! crate's error codes, the `#[wasm_bindgen]` ones turn them into
//! `JsError`s.

use irondrive_crypto::format::chain::{ChainKind, ChainRecord};
use irondrive_crypto::format::header::Header;
use irondrive_crypto::format::reader::{self, BlobRef};
use irondrive_crypto::format::writer::{self, FileParams};
use irondrive_crypto::format::DEFAULT_CHUNK_SHIFT;
use irondrive_crypto::meta::{decrypt_metadata, FileMeta, Metadata};
use irondrive_crypto::names::{self, NameContext};
use irondrive_crypto::records::VersionRecord;
use irondrive_crypto::wrap::unwrap;
use irondrive_crypto::{kdf, Id, Key};
use serde_json::{json, Value};
use wasm_bindgen::prelude::*;

use super::super::Vault;
use super::{
    bytes, code, file_meta, hex32, id_field, je, new_id, num, num32, opt_id, parse, record_from,
    record_with_wrap, sha256, text, Drive, R,
};
use crate::b64;

impl Vault {
    fn user_r(&self) -> R<Id> {
        self.user.ok_or("locked")
    }

    fn ark_r(&self) -> R<(&Key, u32)> {
        self.ark.as_ref().map(|(k, v)| (k, *v)).ok_or("locked")
    }

    fn signer(&self) -> R<&irondrive_crypto::sign::SigningKey> {
        self.account
            .as_ref()
            .map(|(k, _)| k.signing())
            .ok_or("locked")
    }

    fn new_library_r(&mut self) -> R<String> {
        let user = self.user_r()?;
        let (ark, ark_version) = self.ark_r()?;
        let id = new_id()?;
        let root = Key::generate().map_err(code)?;
        let record =
            record_with_wrap(ChainKind::NodeKey, (&root, id, 1), (ark, user, ark_version))?;
        self.drive = Drive::default();
        self.drive.library = Some((id, 1));
        self.drive.keep(id, 1, root, &record);
        Ok(
            json!({ "id": id.to_hyphenated(), "root_key": b64::encode(&record.to_bytes()) })
                .to_string(),
        )
    }

    fn open_library_r(&mut self, library: &str) -> R<String> {
        let user = self.user_r()?;
        let (ark, ark_version) = self.ark_r()?;
        let v = parse(library)?;
        let id = id_field(&v, "id")?;
        let epoch = num32(&v, "epoch")?;
        let mut drive = Drive {
            library: Some((id, epoch)),
            ..Drive::default()
        };
        let roots = v
            .get("root_keys")
            .and_then(Value::as_array)
            .ok_or("malformed")?;
        for k in roots {
            let record = record_from(text(k, "record")?)?;
            if record.kind != ChainKind::NodeKey
                || record.child_id != id
                || record.parent_id != user
                || record.parent_key_version != ark_version
            {
                return Err("malformed");
            }
            let root = unwrap(ark, &record.wrap, &record.context()).map_err(code)?;
            drive.keep(id, record.child_key_version, root, &record);
        }
        // The current epoch itself, not a fallback.
        drive.current(&id)?;
        self.drive = drive;
        Ok(json!({ "id": id.to_hyphenated(), "epoch": epoch }).to_string())
    }

    fn open_entry(&mut self, e: &Value) -> R<Value> {
        let id = id_field(e, "id")?;
        let parent = id_field(e, "parent_id")?;
        let mut keys: Vec<&Value> = e
            .get("keys")
            .and_then(Value::as_array)
            .map(|a| a.iter().collect())
            .unwrap_or_default();
        keys.sort_by_key(|k| k.get("key_version").and_then(Value::as_u64).unwrap_or(0));
        for k in keys {
            let Ok(record) = text(k, "record").and_then(record_from) else {
                continue;
            };
            if record.child_id == id {
                // A version under a parent this tab hasn't opened is skipped.
                let _ = self.drive.open_record(&record);
            }
        }
        let name_version = num32(e, "name_key_version")?;
        let folder_key = self.drive.key(&parent, name_version)?;
        let ctx = NameContext {
            entry_id: id,
            parent_id: parent,
            parent_key_version: name_version,
        };
        let name = names::decrypt_name(folder_key, &ctx, &bytes(e, "enc_name")?).map_err(code)?;
        let mut out = json!({
            "id": id.to_hyphenated(),
            "kind": e.get("kind"),
            "parent_id": parent.to_hyphenated(),
            "etag": e.get("etag"),
            "name": name,
            "conflicts": e.get("conflicts"),
            "deleted_at": e.get("deleted_at"),
        });
        if let Some(v) = e.get("version").filter(|v| !v.is_null()) {
            out["version_id"] = v.get("id").cloned().unwrap_or(Value::Null);
            out["stored"] = v.get("size").cloned().unwrap_or(Value::Null);
            let vk = self.drive.version_key(&id, v)?;
            let (be, bv) = Drive::blob_ids(&id, v)?;
            let meta =
                decrypt_metadata(&vk, &be, &bv, &bytes(v, "enc_meta")?, false).map_err(code)?;
            if let Metadata::File(f) = &meta {
                out["size"] = json!(f.size);
                out["mime"] = json!(f.mime);
                out["mtime"] = json!(f.mtime);
            }
        }
        Ok(out)
    }

    fn new_folder_r(&mut self, parent_id: &str, name: &str) -> R<String> {
        let parent = Id::parse(parent_id).map_err(code)?;
        let id = new_id()?;
        let mut body = self.drive.seal_name(&id, &parent, name)?;
        let (pv, opened) = self.drive.current(&parent)?;
        let key = Key::generate().map_err(code)?;
        let record =
            record_with_wrap(ChainKind::NodeKey, (&key, id, 1), (&opened.key, parent, pv))?;
        body["id"] = json!(id.to_hyphenated());
        body["key"] = json!(b64::encode(&record.to_bytes()));
        self.drive.keep(id, 1, key, &record);
        Ok(body.to_string())
    }

    fn move_key_r(&mut self, entry_id: &str, parent_id: &str) -> R<String> {
        let entry = Id::parse(entry_id).map_err(code)?;
        let parent = Id::parse(parent_id).map_err(code)?;
        let (version, opened) = self.drive.current(&entry)?;
        let key = opened.key.clone();
        let (pv, p) = self.drive.current(&parent)?;
        let next = version + 1;
        let record = record_with_wrap(
            ChainKind::NodeKey,
            (&key, entry, next),
            (&p.key, parent, pv),
        )?;
        self.drive.keep(entry, next, key, &record);
        Ok(b64::encode(&record.to_bytes()))
    }

    fn prepare_upload_r(&mut self, req: &str) -> R<String> {
        let req = parse(req)?;
        let parent = id_field(&req, "parent_id")?;
        let name = text(&req, "name")?;
        let mut out = json!({});
        let (entry, fv) = match opt_id(&req, "entry_id")? {
            Some(entry) => (entry, self.drive.current(&entry)?.0),
            None => {
                let entry = new_id()?;
                out["name"] = self.drive.seal_name(&entry, &parent, name)?;
                let (pv, p) = self.drive.current(&parent)?;
                let key = Key::generate().map_err(code)?;
                let record =
                    record_with_wrap(ChainKind::NodeKey, (&key, entry, 1), (&p.key, parent, pv))?;
                out["file_key"] = json!(b64::encode(&record.to_bytes()));
                self.drive.keep(entry, 1, key, &record);
                (entry, 1)
            }
        };
        let version = new_id()?;
        let vk = Key::generate().map_err(code)?;
        let file_key = self.drive.key(&entry, fv)?;
        let vrec = record_with_wrap(
            ChainKind::VersionKey,
            (&vk, version, 0),
            (file_key, entry, fv),
        )?;
        let mut chain = vec![vrec];
        chain.extend(self.drive.chain_from(entry, fv)?);
        let path = req
            .get("path")
            .and_then(Value::as_array)
            .map(|a| {
                a.iter()
                    .filter_map(|p| p.as_str().map(str::to_string))
                    .collect()
            })
            .unwrap_or_default();
        let meta = Metadata::File(FileMeta {
            mime: text(&req, "mime")?.to_string(),
            mtime: i64::try_from(num(&req, "mtime")?).map_err(|_| "malformed")?,
            name: name.to_string(),
            path,
            sha256: hex32(text(&req, "sha256")?)?,
            size: num(&req, "size")?,
        });
        let params = FileParams {
            entry_id: entry,
            version_id: version,
            chunk_shift: DEFAULT_CHUNK_SHIFT,
            chain: &chain,
            metadata: &meta,
        };
        let (header, _) = writer::start(&vk, &params).map_err(code)?;
        let parsed = Header::parse(&header).map_err(code)?;
        let content_key = kdf::content_key(&vk, parsed.nonce_seed());
        out["entry_id"] = json!(entry.to_hyphenated());
        out["version_id"] = json!(version.to_hyphenated());
        out["header"] = json!(b64::encode(&header));
        out["content_key"] = json!(b64::encode(content_key.as_bytes()));
        out["header_hash"] = json!(b64::encode(&parsed.hash()));
        out["chunk_size"] = json!(1u32 << DEFAULT_CHUNK_SHIFT);
        out["key_record"] = json!(b64::encode(&chain[0].to_bytes()));
        out["enc_meta"] = json!(b64::encode(parsed.enc_meta()));
        Ok(out.to_string())
    }

    fn resume_upload_r(&mut self, session: &str) -> R<String> {
        let s = parse(session)?;
        let entry = id_field(&s, "entry_id")?;
        let version = id_field(&s, "version_id")?;
        if let Some(file_key) = s.get("file_key").and_then(Value::as_str) {
            let record = record_from(file_key)?;
            if record.child_id != entry {
                return Err("malformed");
            }
            self.drive.open_record(&record)?;
        }
        let as_version =
            json!({ "id": version.to_hyphenated(), "key_record": s.get("key_record") });
        let vk = self.drive.version_key(&entry, &as_version)?;
        let header = Header::parse(&bytes(&s, "header")?).map_err(code)?;
        let opened = reader::open(&header, &vk, &BlobRef::content(entry, version)).map_err(code)?;
        Ok(json!({
            "content_key": b64::encode(opened.content_key().as_bytes()),
            "header_hash": b64::encode(opened.header_hash()),
            "chunk_size": 1u32 << header.chunk_shift(),
        })
        .to_string())
    }

    fn sign_version_r(&self, req: &str) -> R<String> {
        let r = parse(req)?;
        let record = VersionRecord {
            entry_id: id_field(&r, "entry_id")?,
            version_id: id_field(&r, "version_id")?,
            previous_version_id: opt_id(&r, "previous_version_id")?,
            ciphertext_sha256: hex32(text(&r, "ciphertext_sha256")?)?,
            meta_sha256: sha256(&bytes(&r, "enc_meta")?),
            device_id: opt_id(&r, "device_id")?.unwrap_or(Id::NIL),
            source_version_id: opt_id(&r, "source_version_id")?,
        };
        Ok(b64::encode(&self.signer()?.sign(&record.encode())))
    }

    fn open_version_r(&mut self, entry: &str, version: &str, header: &[u8]) -> R<String> {
        let e = parse(entry)?;
        let v = parse(version)?;
        let entry_id = id_field(&e, "id")?;
        let vk = self.drive.version_key(&entry_id, &v)?;
        let (be, bv) = Drive::blob_ids(&entry_id, &v)?;
        let parsed = Header::parse(header).map_err(code)?;
        let opened = reader::open(&parsed, &vk, &BlobRef::content(be, bv)).map_err(code)?;
        Ok(json!({
            "content_key": b64::encode(opened.content_key().as_bytes()),
            "header_hash": b64::encode(opened.header_hash()),
            "header_length": parsed.len(),
            "chunk_size": 1u64 << parsed.chunk_shift(),
            "metadata": file_meta(opened.metadata()),
        })
        .to_string())
    }

    fn copy_version_r(&mut self, req: &str) -> R<String> {
        let r = parse(req)?;
        let target = id_field(&r, "target_id")?;
        let source_entry = r.get("source_entry").ok_or("malformed")?;
        let source = r.get("source_version").ok_or("malformed")?;
        let source_entry_id = id_field(source_entry, "id")?;
        if opt_id(source, "source_version_id")?.is_some() {
            return Err("malformed");
        }
        let vk = self.drive.version_key(&source_entry_id, source)?;
        let (fv, opened) = self.drive.current(&target)?;
        let version = new_id()?;
        let record = record_with_wrap(
            ChainKind::VersionKey,
            (&vk, version, 0),
            (&opened.key, target, fv),
        )?;
        let previous = opt_id(&r, "previous_version_id")?;
        let device = opt_id(&r, "device_id")?;
        let signed = VersionRecord {
            entry_id: target,
            version_id: version,
            previous_version_id: previous,
            ciphertext_sha256: hex32(text(source, "sha256")?)?,
            meta_sha256: sha256(&bytes(source, "enc_meta")?),
            device_id: device.unwrap_or(Id::NIL),
            source_version_id: Some(id_field(source, "id")?),
        };
        let sig = self.signer()?.sign(&signed.encode());
        Ok(json!({
            "version_id": version.to_hyphenated(),
            "source_version_id": text(source, "id")?,
            "key_record": b64::encode(&record.to_bytes()),
            "previous_version_id": previous.map(|p| p.to_hyphenated()),
            "device_id": device.map(|d| d.to_hyphenated()),
            "author_sig": b64::encode(&sig),
        })
        .to_string())
    }

    fn fresh_path_r(&mut self, entries: &str) -> R<String> {
        let list = parse(entries)?;
        let mut records = Vec::new();
        for e in list.as_array().ok_or("malformed")? {
            let id = id_field(e, "id")?;
            let parent = id_field(e, "parent_id")?;
            let (version, opened) = self.drive.current(&id)?;
            let record = ChainRecord::parse(&opened.record).map_err(code)?;
            let key = opened.key.clone();
            let (pv, p) = self.drive.current(&parent)?;
            if record.parent_id == parent && record.parent_key_version == pv {
                continue;
            }
            let next = version + 1;
            let fresh =
                record_with_wrap(ChainKind::NodeKey, (&key, id, next), (&p.key, parent, pv))?;
            self.drive.keep(id, next, key, &fresh);
            records.push(b64::encode(&fresh.to_bytes()));
        }
        Ok(json!(records).to_string())
    }
}

#[wasm_bindgen]
impl Vault {
    /// A new library: `{"id", "root_key"}`, epoch 1 of its root key under
    /// the current ARK. The vault keeps it open.
    #[wasm_bindgen(js_name = newLibrary)]
    pub fn new_library(&mut self) -> Result<String, JsError> {
        self.new_library_r().map_err(je)
    }

    /// Open a library (`GET /api/v1/e2ee/library`): every root key epoch,
    /// wrapped under the current ARK. Returns `{"id", "epoch"}`.
    #[wasm_bindgen(js_name = openLibrary)]
    pub fn open_library(&mut self, library: &str) -> Result<String, JsError> {
        self.open_library_r(library).map_err(je)
    }

    /// Open the entries of a listing (parents first): their key versions
    /// where the parent's key is open, names and current metadata. Returns,
    /// per entry, `{"id", "kind", "parent_id", "etag", "name", "size",
    /// "mime", "mtime", "version_id", "stored", "conflicts", "deleted_at"}`,
    /// or `{"id", "error"}` with the code of what failed.
    #[wasm_bindgen(js_name = openEntries)]
    pub fn open_entries(&mut self, entries: &str) -> Result<String, JsError> {
        self.drive.library().map_err(je)?;
        let list = parse(entries).map_err(je)?;
        let mut out = Vec::new();
        for e in list.as_array().ok_or_else(|| je("malformed"))? {
            out.push(match self.open_entry(e) {
                Ok(v) => v,
                Err(c) => json!({ "id": e.get("id"), "error": c }),
            });
        }
        Ok(Value::Array(out).to_string())
    }

    /// `{"enc_name", "name_key_version", "name_mac"}` of `name` for
    /// `entry_id` in folder `parent_id` (renames, restores, moves).
    #[wasm_bindgen(js_name = sealName)]
    pub fn seal_name(
        &self,
        entry_id: &str,
        parent_id: &str,
        name: &str,
    ) -> Result<String, JsError> {
        let entry = Id::parse(entry_id).map_err(|e| je(e.code()))?;
        let parent = Id::parse(parent_id).map_err(|e| je(e.code()))?;
        Ok(self
            .drive
            .seal_name(&entry, &parent, name)
            .map_err(je)?
            .to_string())
    }

    /// A new folder in `parent_id`: the body of `POST …/entries/<parent>/folders`.
    #[wasm_bindgen(js_name = newFolder)]
    pub fn new_folder(&mut self, parent_id: &str, name: &str) -> Result<String, JsError> {
        self.new_folder_r(parent_id, name).map_err(je)
    }

    /// The next key version of `entry_id` under folder `parent_id`, for a
    /// move: the same key wrapped again, so name MACs below it don't
    /// change. Returns the record, base64.
    #[wasm_bindgen(js_name = moveKey)]
    pub fn move_key(&mut self, entry_id: &str, parent_id: &str) -> Result<String, JsError> {
        self.move_key_r(entry_id, parent_id).map_err(je)
    }

    /// Start writing a file version. Request: `{"entry_id"?, "parent_id",
    /// "name", "size", "mtime", "mime", "sha256", "path"}` (`entry_id` for a
    /// new version of an existing file; `sha256` is the plaintext's, hex).
    /// Returns `{"entry_id", "version_id", "header", "content_key",
    /// "header_hash", "chunk_size", "key_record", "enc_meta"}`, plus
    /// `"file_key"` and `"name"` for a new file.
    #[wasm_bindgen(js_name = prepareUpload)]
    pub fn prepare_upload(&mut self, req: &str) -> Result<String, JsError> {
        self.prepare_upload_r(req).map_err(je)
    }

    /// Resume an upload from what was kept (`{"entry_id", "version_id",
    /// "header", "key_record", "file_key"?}`): checks the header against the
    /// version key and returns `{"content_key", "header_hash", "chunk_size"}`.
    #[wasm_bindgen(js_name = resumeUpload)]
    pub fn resume_upload(&mut self, session: &str) -> Result<String, JsError> {
        self.resume_upload_r(session).map_err(je)
    }

    /// Sign a version record (§7.6). Request: `{"entry_id", "version_id",
    /// "previous_version_id"?, "ciphertext_sha256" (hex), "enc_meta",
    /// "device_id"?, "source_version_id"?}`. Returns the signature, base64.
    #[wasm_bindgen(js_name = signVersion)]
    pub fn sign_version(&self, req: &str) -> Result<String, JsError> {
        self.sign_version_r(req).map_err(je)
    }

    /// Open a version for reading. `entry` and `version` are the server's
    /// JSON, `header` the first `H` bytes of the blob. Checks that the header
    /// names that version (or its source) and the key commitment. Returns
    /// `{"content_key", "header_hash", "header_length", "chunk_size",
    /// "metadata"}`.
    #[wasm_bindgen(js_name = openVersion)]
    pub fn open_version(
        &mut self,
        entry: &str,
        version: &str,
        header: &[u8],
    ) -> Result<String, JsError> {
        self.open_version_r(entry, version, header).map_err(je)
    }

    /// A copy of a version as a new version of `target_id` (restore, "Use
    /// this one", "Keep both"). Request: `{"target_id", "source_entry",
    /// "source_version", "previous_version_id"?, "device_id"?}`. Returns the
    /// copy body of `POST …/versions`.
    #[wasm_bindgen(js_name = copyVersion)]
    pub fn copy_version(&mut self, req: &str) -> Result<String, JsError> {
        self.copy_version_r(req).map_err(je)
    }

    /// New key versions for the folders on a path whose newest key version
    /// isn't under its current parent any more (after a folder above
    /// moved), for `POST …/keys`. `entries` is the path from the top level
    /// down, as the server sends it. Returns base64 records, top-down.
    #[wasm_bindgen(js_name = freshPath)]
    pub fn fresh_path(&mut self, entries: &str) -> Result<String, JsError> {
        self.fresh_path_r(entries).map_err(je)
    }
}
