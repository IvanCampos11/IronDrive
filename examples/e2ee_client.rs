//! A native E2EE client for the cross-client browser tests (web/test,
//! docs/design/e2ee.md §19.2): it signs in with a password, opens the
//! account and the library with `irondrive-crypto`, and gets or puts a file
//! at the top level of the library over the JSON API, like the desktop app
//! will. The browser encrypts chunks with WebCrypto; this side uses the
//! crate's own reader and writer, so each opens what the other wrote.
//!
//! Built with `cargo build --example e2ee_client`. It uses the
//! dev-dependencies (the crate's `client` feature), so it's never part of
//! the server.
//!
//! ```text
//! e2ee_client <url> <username> <password> get <name> <out-file>
//! e2ee_client <url> <username> <password> put <name> <in-file>
//! ```

use std::process::ExitCode;
use std::time::{SystemTime, UNIX_EPOCH};

use base64::engine::general_purpose::STANDARD;
use base64::Engine as _;
use irondrive_crypto::account::AccountKeys;
use irondrive_crypto::format::chain::{ChainKind, ChainRecord, CHAIN_WRAP_LEN};
use irondrive_crypto::format::header::Header;
use irondrive_crypto::format::reader::{decrypt, unwrap_chain, BlobRef};
use irondrive_crypto::format::writer::{encrypt, FileParams};
use irondrive_crypto::kdf::{password_keys, KDF_V1};
use irondrive_crypto::meta::{FileMeta, Metadata};
use irondrive_crypto::names::{decrypt_name, encrypt_name, name_mac, name_mac_key, NameContext};
use irondrive_crypto::records::VersionRecord;
use irondrive_crypto::slots::open_password_slot;
use irondrive_crypto::wrap::{unwrap, wrap};
use irondrive_crypto::{Id, Key};
use serde_json::{json, Value};
use sha2::{Digest, Sha256};

type Res<T> = Result<T, String>;

fn err<E: std::fmt::Debug>(e: E) -> String {
    format!("{e:?}")
}

fn b64(bytes: &[u8]) -> String {
    STANDARD.encode(bytes)
}

fn unb64(v: &Value) -> Res<Vec<u8>> {
    let text = v.as_str().ok_or("expected a base64 string")?;
    STANDARD.decode(text).map_err(err)
}

fn id(v: &Value) -> Res<Id> {
    Id::parse(v.as_str().ok_or("expected an ID")?).map_err(err)
}

fn num(v: &Value) -> Res<u32> {
    v.as_u64()
        .and_then(|n| u32::try_from(n).ok())
        .ok_or_else(|| format!("expected a number, got {v}"))
}

fn sha(bytes: &[u8]) -> [u8; 32] {
    Sha256::digest(bytes).into()
}

fn new_id() -> Id {
    Id::from_bytes(*uuid::Uuid::new_v4().as_bytes())
}

/// A chain record with a real wrap of `child` under `parent`.
fn record(kind: ChainKind, child: (&Key, Id, u32), parent: (&Key, Id, u32)) -> Res<ChainRecord> {
    let mut r = ChainRecord {
        kind,
        child_id: child.1,
        child_key_version: child.2,
        parent_id: parent.1,
        parent_key_version: parent.2,
        wrap: [0; CHAIN_WRAP_LEN],
    };
    r.wrap = wrap(parent.0, child.0, &r.context()).map_err(err)?;
    Ok(r)
}

struct Http {
    agent: ureq::Agent,
    base: String,
    token: Option<String>,
}

struct Answer {
    status: u16,
    body: Vec<u8>,
    repr_digest: Option<String>,
}

impl Answer {
    fn json(&self) -> Res<Value> {
        serde_json::from_slice(&self.body).map_err(err)
    }

    /// The JSON body of a `200`, or the error the server sent.
    fn ok(&self, what: &str) -> Res<Value> {
        if self.status != 200 {
            return Err(format!(
                "{what}: HTTP {}: {}",
                self.status,
                String::from_utf8_lossy(&self.body)
            ));
        }
        self.json()
    }
}

impl Http {
    fn new(base: &str) -> Self {
        let config = ureq::Agent::config_builder()
            .http_status_as_error(false)
            .build();
        Http {
            agent: ureq::Agent::new_with_config(config),
            base: base.trim_end_matches('/').to_string(),
            token: None,
        }
    }

    fn read(mut res: ureq::http::Response<ureq::Body>) -> Res<Answer> {
        let status = res.status().as_u16();
        let repr_digest = res
            .headers()
            .get("repr-digest")
            .and_then(|v| v.to_str().ok())
            .map(str::to_string);
        let body = res
            .body_mut()
            .with_config()
            .limit(u64::MAX)
            .read_to_vec()
            .map_err(err)?;
        Ok(Answer {
            status,
            body,
            repr_digest,
        })
    }

    fn get(&self, path: &str) -> Res<Answer> {
        let mut req = self.agent.get(format!("{}{path}", self.base));
        if let Some(t) = &self.token {
            req = req.header("Authorization", format!("Bearer {t}"));
        }
        Self::read(req.call().map_err(err)?)
    }

    fn send(
        &self,
        put: bool,
        path: &str,
        content_type: &str,
        body: Vec<u8>,
        headers: &[(&str, String)],
    ) -> Res<Answer> {
        let url = format!("{}{path}", self.base);
        let mut req = if put {
            self.agent.put(url)
        } else {
            self.agent.post(url)
        };
        req = req.header("Content-Type", content_type);
        if let Some(t) = &self.token {
            req = req.header("Authorization", format!("Bearer {t}"));
        }
        for (k, v) in headers {
            req = req.header(*k, v.as_str());
        }
        Self::read(req.send(body).map_err(err)?)
    }

    fn post_json(&self, path: &str, body: &Value, headers: &[(&str, String)]) -> Res<Answer> {
        self.send(
            false,
            path,
            "application/json",
            serde_json::to_vec(body).map_err(err)?,
            headers,
        )
    }
}

/// An open account and its library's root key.
struct Opened {
    account: AccountKeys,
    library: Id,
    epoch: u32,
    root: Key,
    /// Epoch 1 of the root key: name MACs at the top level use it (§6.2).
    first_root: Key,
}

fn sign_in(http: &mut Http, username: &str, password: &str) -> Res<Opened> {
    let pre = http
        .post_json(
            "/api/v1/auth/prelogin",
            &json!({ "username": username }),
            &[],
        )?
        .ok("prelogin")?;
    let keys = password_keys(KDF_V1, password, &unb64(&pre["salt"])?).map_err(err)?;
    let login = http
        .post_json(
            "/api/v1/auth/login",
            &json!({ "username": username, "auth_key": b64(keys.auth_key.as_bytes()) }),
            &[],
        )?
        .ok("login")?;
    http.token = Some(login["token"].as_str().ok_or("no token")?.to_string());
    let uid = id(&login["user"]["id"])?;

    let state = http.get("/api/v1/e2ee/account")?.ok("account")?;
    let slot = state["slots"]
        .as_array()
        .and_then(|s| s.iter().find(|s| s["kind"] == 2))
        .ok_or("no password slot")?;
    let ark = open_password_slot(
        &keys.slot_key,
        &uid,
        &id(&slot["slot_id"])?,
        num(&slot["ark_version"])?,
        &unb64(&slot["sealed_ark"])?,
    )
    .map_err(err)?;
    let (kv, av) = (num(&state["key_version"])?, num(&state["ark_version"])?);
    let account =
        AccountKeys::open(&ark, &uid, kv, av, &unb64(&state["enc_private"])?).map_err(err)?;
    let bundle = state["bundles"]
        .as_array()
        .and_then(|b| b.iter().find(|b| b["key_version"] == kv))
        .ok_or("no bundle")?;
    if account.public_keys().sig.to_bytes().to_vec() != unb64(&bundle["sig_pub"])? {
        return Err("the account key doesn't match its bundle".into());
    }

    let lib = http.get("/api/v1/e2ee/library")?.ok("library")?;
    let library = id(&lib["id"])?;
    let epoch = num(&lib["epoch"])?;
    let root_at = |want: u32| -> Res<Key> {
        let rec = lib["root_keys"]
            .as_array()
            .and_then(|r| r.iter().find(|r| r["epoch"] == want))
            .ok_or("no root key")?;
        let rec = ChainRecord::parse(&unb64(&rec["record"])?).map_err(err)?;
        if rec.kind != ChainKind::NodeKey
            || rec.child_id != library
            || rec.child_key_version != want
            || rec.parent_id != uid
            || rec.parent_key_version != av
        {
            return Err("the library's root key record names something else".into());
        }
        unwrap(&ark, &rec.wrap, &rec.context()).map_err(err)
    };
    Ok(Opened {
        account,
        library,
        epoch,
        root: root_at(epoch)?,
        first_root: root_at(1)?,
    })
}

/// Download the top-level file `name`, check it and write it to `out`.
fn get(http: &Http, o: &Opened, name: &str, out: &str) -> Res<Value> {
    let path = format!(
        "/api/v1/e2ee/entries/{}/children",
        o.library.to_hyphenated()
    );
    let children = http.get(&path)?.ok("children")?;
    let mut found = None;
    for e in children["entries"].as_array().ok_or("no entries")? {
        if e["kind"] != "file" || num(&e["name_key_version"])? != o.epoch {
            continue;
        }
        let ctx = NameContext {
            entry_id: id(&e["id"])?,
            parent_id: o.library,
            parent_key_version: o.epoch,
        };
        if decrypt_name(&o.root, &ctx, &unb64(&e["enc_name"])?).map_err(err)? == name {
            found = Some(e.clone());
        }
    }
    let e = found.ok_or_else(|| format!("no file called {name}"))?;
    let v = &e["version"];
    let vid = v["id"].as_str().ok_or("no version")?;
    let raw = http.get(&format!("/api/v1/e2ee/versions/{vid}/blob"))?;
    if raw.status != 200 {
        return Err(format!("blob: HTTP {}", raw.status));
    }
    let digest = format!("sha-256=:{}:", b64(&sha(&raw.body)));
    if raw.repr_digest.as_deref() != Some(digest.as_str()) {
        return Err("Repr-Digest doesn't match the blob".into());
    }
    let header = Header::parse(&raw.body).map_err(err)?;
    // The chain in the header starts with the version's own stored record.
    if header.chain().first().map(|r| r.to_bytes().to_vec()) != Some(unb64(&v["key_record"])?) {
        return Err("the header's key chain isn't the version's".into());
    }
    let vk = unwrap_chain(header.chain(), &o.root).map_err(err)?;
    let want = match v["source_version_id"].as_str() {
        Some(src) => BlobRef::content(id(&v["source_entry_id"])?, Id::parse(src).map_err(err)?),
        None => BlobRef::content(id(&e["id"])?, Id::parse(vid).map_err(err)?),
    };
    let (meta, plain) = decrypt(&raw.body, &vk, &want).map_err(err)?;
    let Metadata::File(meta) = meta else {
        return Err("not a file".into());
    };
    if meta.size != plain.len() as u64 || meta.sha256 != sha(&plain) {
        return Err("the metadata doesn't match the content".into());
    }
    std::fs::write(out, &plain[..]).map_err(err)?;
    Ok(json!({ "entry_id": e["id"], "version_id": vid, "size": plain.len(), "name": meta.name }))
}

/// Upload `input` as a new top-level file `name`.
fn put(http: &Http, o: &Opened, name: &str, input: &str) -> Res<Value> {
    let data = std::fs::read(input).map_err(err)?;
    let file = new_id();
    let file_key = Key::generate().map_err(err)?;
    let file_rec = record(
        ChainKind::NodeKey,
        (&file_key, file, 1),
        (&o.root, o.library, o.epoch),
    )?;
    let version = new_id();
    let vk = Key::generate().map_err(err)?;
    let version_rec = record(
        ChainKind::VersionKey,
        (&vk, version, 0),
        (&file_key, file, 1),
    )?;
    let chain = [version_rec, file_rec];
    let mtime = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_err(err)?
        .as_millis();
    let meta = Metadata::File(FileMeta {
        mime: "application/octet-stream".into(),
        mtime: i64::try_from(mtime).map_err(err)?,
        name: name.into(),
        path: Vec::new(),
        sha256: sha(&data),
        size: data.len() as u64,
    });
    // 64 KiB crypto chunks: the browser reads whatever shift the header has.
    let params = FileParams {
        entry_id: file,
        version_id: version,
        chunk_shift: 16,
        chain: &chain,
        metadata: &meta,
    };
    let blob = encrypt(&vk, &params, &data).map_err(err)?;
    let enc_meta = Header::parse(&blob).map_err(err)?.enc_meta().to_vec();

    let ctx = NameContext {
        entry_id: file,
        parent_id: o.library,
        parent_key_version: o.epoch,
    };
    let enc_name = encrypt_name(&o.root, &ctx, name).map_err(err)?;
    let mac = name_mac(&name_mac_key(&o.first_root), name).map_err(err)?;

    let start = json!({
        "container_id": o.library.to_hyphenated(),
        "entry_id": file.to_hyphenated(),
        "version_id": version.to_hyphenated(),
        "size": blob.len(),
    });
    let up = http
        .post_json("/api/v1/e2ee/uploads", &start, &[])?
        .ok("start upload")?;
    let upload_id = up["upload_id"].as_str().ok_or("no upload ID")?;
    let size = usize::try_from(up["chunk_size"].as_u64().ok_or("no chunk size")?).map_err(err)?;
    for (i, chunk) in blob.chunks(size).enumerate() {
        let path = format!("/api/v1/e2ee/uploads/{upload_id}/chunks/{i}");
        http.send(true, &path, "application/octet-stream", chunk.to_vec(), &[])?
            .ok("chunk")?;
    }
    let signed = VersionRecord {
        entry_id: file,
        version_id: version,
        previous_version_id: None,
        ciphertext_sha256: sha(&blob),
        meta_sha256: sha(&enc_meta),
        device_id: Id::NIL,
        source_version_id: None,
    };
    let sig = o.account.signing().sign(&signed.encode());
    let body = json!({
        "version": {
            "key_record": b64(&version_rec.to_bytes()),
            "enc_meta": b64(&enc_meta),
            "previous_version_id": null,
            "author_sig": b64(&sig),
        },
        "entry": {
            "parent_id": o.library.to_hyphenated(),
            "enc_name": b64(&enc_name),
            "name_key_version": o.epoch,
            "name_mac": b64(&mac),
            "key": b64(&file_rec.to_bytes()),
        },
    });
    let digest = format!("sha-256=:{}:", b64(&sha(&blob)));
    let path = format!("/api/v1/e2ee/uploads/{upload_id}/commit");
    let done = http
        .post_json(&path, &body, &[("Content-Digest", digest)])?
        .ok("commit")?;
    Ok(
        json!({ "entry_id": done["entry"]["id"], "version_id": done["version"]["id"], "size": data.len() }),
    )
}

fn run() -> Res<Value> {
    let args: Vec<String> = std::env::args().collect();
    let [_, url, username, password, command, name, file] = args.as_slice() else {
        return Err("usage: e2ee_client <url> <username> <password> get|put <name> <file>".into());
    };
    let mut http = Http::new(url);
    let opened = sign_in(&mut http, username, password)?;
    match command.as_str() {
        "get" => get(&http, &opened, name, file),
        "put" => put(&http, &opened, name, file),
        other => Err(format!("unknown command {other}")),
    }
}

fn main() -> ExitCode {
    // Only plain HTTP to a test server, but ureq wants a TLS provider set.
    let _ = rustls::crypto::ring::default_provider().install_default();
    match run() {
        Ok(summary) => {
            println!("{summary}");
            ExitCode::SUCCESS
        }
        Err(e) => {
            eprintln!("e2ee_client: {e}");
            ExitCode::FAILURE
        }
    }
}
