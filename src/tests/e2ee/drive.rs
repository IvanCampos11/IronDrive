//! Files in an E2EE library, driven like a real client: keys, names,
//! metadata and `IDE1` blobs are made with `irondrive-crypto` (client
//! feature), and the server only ever sees records and ciphertext.

use irondrive_crypto::format::chain::{ChainKind, ChainRecord, CHAIN_WRAP_LEN};
use irondrive_crypto::format::header::Header;
use irondrive_crypto::format::reader::{decrypt, unwrap_chain, BlobRef};
use irondrive_crypto::format::writer::{encrypt, FileParams};
use irondrive_crypto::meta::{FileMeta, Metadata};
use irondrive_crypto::names::{encrypt_name, name_mac, name_mac_key, NameContext};
use irondrive_crypto::records::VersionRecord;
use irondrive_crypto::wrap::wrap;
use irondrive_crypto::{Id, Key};
use rocket::http::{ContentType, Header as HttpHeader, Method, Status};
use rocket::local::asynchronous::Client;
use rocket::serde::json::serde_json::{self, json, Value};
use sha2::{Digest, Sha256};

use super::client::{b, new_id, Account};
use crate::tests::library_fs::auth_header;

pub fn sha(bytes: &[u8]) -> [u8; 32] {
    Sha256::digest(bytes).into()
}

/// A chain record with a real wrap of `child` under `parent`.
pub fn record(kind: ChainKind, child: (&Key, Id, u32), parent: (&Key, Id, u32)) -> ChainRecord {
    let mut r = ChainRecord {
        kind,
        child_id: child.1,
        child_key_version: child.2,
        parent_id: parent.1,
        parent_key_version: parent.2,
        wrap: [0; CHAIN_WRAP_LEN],
    };
    r.wrap = wrap(parent.0, child.0, &r.context()).unwrap();
    r
}

/// A folder, a file or the root, as the client holds it.
#[derive(Clone)]
pub struct Node {
    pub id: Id,
    pub key: Key,
    pub version: u32,
    /// The key version 1, which name MACs in a folder use (§6.2).
    pub first_key: Key,
    /// This key version's record, then each ancestor's, up to the root.
    pub chain: Vec<ChainRecord>,
}

impl Node {
    pub fn hyph(&self) -> String {
        self.id.to_hyphenated()
    }

    /// A new key version of this node under `parent` (a move).
    pub fn rekeyed(&self, parent: &Node) -> Node {
        let version = self.version + 1;
        let rec = record(
            ChainKind::NodeKey,
            (&self.key, self.id, version),
            (&parent.key, parent.id, parent.version),
        );
        let mut chain = vec![rec];
        chain.extend(parent.chain.iter().copied());
        Node {
            version,
            chain,
            ..self.clone()
        }
    }
}

pub struct Lib {
    pub id: Id,
    pub root: Node,
}

/// A request with a token, JSON body and extra headers.
pub async fn call(
    client: &Client,
    token: &str,
    method: Method,
    url: &str,
    body: Option<Value>,
    headers: &[(&str, String)],
) -> (Status, Value) {
    let mut req = client
        .req(method, url.to_string())
        .header(auth_header(token));
    for (name, value) in headers {
        req = req.header(HttpHeader::new(name.to_string(), value.clone()));
    }
    if let Some(b) = body {
        req = req.header(ContentType::JSON).body(b.to_string());
    }
    let r = req.dispatch().await;
    let status = r.status();
    let text = r.into_string().await.unwrap_or_default();
    (status, serde_json::from_str(&text).unwrap_or(Value::Null))
}

pub async fn get_json(client: &Client, token: &str, url: &str) -> (Status, Value) {
    call(client, token, Method::Get, url, None, &[]).await
}

/// Raw bytes and the response headers that matter here.
pub struct Raw {
    pub status: Status,
    pub bytes: Vec<u8>,
    pub content_range: Option<String>,
    pub repr_digest: Option<String>,
}

pub async fn get_raw(client: &Client, token: &str, url: &str, range: Option<&str>) -> Raw {
    let mut req = client.get(url.to_string()).header(auth_header(token));
    if let Some(r) = range {
        req = req.header(HttpHeader::new("Range", r.to_string()));
    }
    let r = req.dispatch().await;
    let status = r.status();
    let content_range = r.headers().get_one("Content-Range").map(str::to_string);
    let repr_digest = r.headers().get_one("Repr-Digest").map(str::to_string);
    Raw {
        status,
        bytes: r.into_bytes().await.unwrap_or_default(),
        content_range,
        repr_digest,
    }
}

pub async fn create_library(client: &Client, account: &Account) -> Lib {
    let id = new_id();
    let root = Key::generate().unwrap();
    let rec = record(
        ChainKind::NodeKey,
        (&root, id, 1),
        (&account.ark, account.uid, account.ark_version),
    );
    let (s, v) = call(
        client,
        &account.token,
        Method::Post,
        "/api/v1/e2ee/library",
        Some(json!({ "id": id.to_hyphenated(), "root_key": b(&rec.to_bytes()) })),
        &[],
    )
    .await;
    assert_eq!(s, Status::Ok, "{v}");
    Lib {
        id,
        root: Node {
            id,
            key: root.clone(),
            version: 1,
            first_key: root,
            chain: Vec::new(),
        },
    }
}

/// A new node below `parent`, with key version 1.
pub fn child_of(parent: &Node, id: Id) -> Node {
    let key = Key::generate().unwrap();
    let rec = record(
        ChainKind::NodeKey,
        (&key, id, 1),
        (&parent.key, parent.id, parent.version),
    );
    let mut chain = vec![rec];
    chain.extend(parent.chain.iter().copied());
    Node {
        id,
        key: key.clone(),
        version: 1,
        first_key: key,
        chain,
    }
}

/// `enc_name`, `name_key_version` and `name_mac` of `name` for `entry` in
/// `parent`.
pub fn name_json(parent: &Node, entry: Id, name: &str) -> Value {
    let ctx = NameContext {
        entry_id: entry,
        parent_id: parent.id,
        parent_key_version: parent.version,
    };
    let enc = encrypt_name(&parent.key, &ctx, name).unwrap();
    let mac = name_mac(&name_mac_key(&parent.first_key), name).unwrap();
    json!({ "enc_name": b(&enc), "name_key_version": parent.version, "name_mac": b(&mac) })
}

pub async fn folder(client: &Client, account: &Account, parent: &Node, name: &str) -> Node {
    let node = child_of(parent, new_id());
    let mut body = name_json(parent, node.id, name);
    body["id"] = json!(node.hyph());
    body["key"] = json!(b(&node.chain[0].to_bytes()));
    let url = format!("/api/v1/e2ee/entries/{}/folders", parent.hyph());
    let (s, v) = call(client, &account.token, Method::Post, &url, Some(body), &[]).await;
    assert_eq!(s, Status::Ok, "{v}");
    node
}

/// One version of a file, encrypted.
pub struct Blob {
    pub entry: Id,
    pub version: Id,
    pub bytes: Vec<u8>,
    pub chain: Vec<ChainRecord>,
}

impl Blob {
    pub fn enc_meta(&self) -> Vec<u8> {
        Header::parse(&self.bytes).unwrap().enc_meta().to_vec()
    }

    pub fn digest(&self) -> String {
        format!("sha-256=:{}:", b(&sha(&self.bytes)))
    }
}

/// Encrypt `data` as version `version` of `file` (64 KiB crypto chunks).
pub fn encrypt_version(file: &Node, version: Id, data: &[u8]) -> Blob {
    let vk = Key::generate().unwrap();
    let vrec = record(
        ChainKind::VersionKey,
        (&vk, version, 0),
        (&file.key, file.id, file.version),
    );
    let mut chain = vec![vrec];
    chain.extend(file.chain.iter().copied());
    let meta = Metadata::File(FileMeta {
        mime: "application/octet-stream".into(),
        mtime: 1_700_000_000_000,
        name: "file.bin".into(),
        path: Vec::new(),
        sha256: sha(data),
        size: data.len() as u64,
    });
    let params = FileParams {
        entry_id: file.id,
        version_id: version,
        chunk_shift: 16,
        chain: &chain,
        metadata: &meta,
    };
    Blob {
        entry: file.id,
        version,
        bytes: encrypt(&vk, &params, data).unwrap(),
        chain,
    }
}

/// The `version` part of a commit, signed by `account`.
pub fn version_json(account: &Account, blob: &Blob, previous: Option<Id>) -> Value {
    let meta = blob.enc_meta();
    let signed = VersionRecord {
        entry_id: blob.entry,
        version_id: blob.version,
        previous_version_id: previous,
        ciphertext_sha256: sha(&blob.bytes),
        meta_sha256: sha(&meta),
        device_id: Id::NIL,
        source_version_id: None,
    };
    let sig = account.keys.signing().sign(&signed.encode());
    json!({
        "key_record": b(&blob.chain[0].to_bytes()),
        "enc_meta": b(&meta),
        "previous_version_id": previous.map(|p| p.to_hyphenated()),
        "author_sig": b(&sig),
    })
}

/// The `entry` part of a first commit.
pub fn new_file_json(parent: &Node, file: &Node, name: &str) -> Value {
    let mut v = name_json(parent, file.id, name);
    v["parent_id"] = json!(parent.hyph());
    v["key"] = json!(b(&file.chain[0].to_bytes()));
    v
}

/// Start an upload of `blob` (declaring `size`).
pub async fn start_upload(
    client: &Client,
    account: &Account,
    lib: &Lib,
    blob: &Blob,
    size: usize,
) -> (Status, Value) {
    call(
        client,
        &account.token,
        Method::Post,
        "/api/v1/e2ee/uploads",
        Some(json!({
            "container_id": lib.id.to_hyphenated(),
            "entry_id": blob.entry.to_hyphenated(),
            "version_id": blob.version.to_hyphenated(),
            "size": size,
        })),
        &[],
    )
    .await
}

pub async fn put_chunk(
    client: &Client,
    token: &str,
    upload_id: &str,
    index: usize,
    bytes: &[u8],
) -> (Status, Value) {
    let r = client
        .put(format!("/api/v1/e2ee/uploads/{upload_id}/chunks/{index}"))
        .header(auth_header(token))
        .header(ContentType::Binary)
        .body(bytes)
        .dispatch()
        .await;
    let status = r.status();
    let text = r.into_string().await.unwrap_or_default();
    (status, serde_json::from_str(&text).unwrap_or(Value::Null))
}

/// Send `bytes` in the session's transport chunks.
pub async fn send_all(client: &Client, token: &str, upload: &Value, bytes: &[u8]) {
    let id = upload["upload_id"].as_str().unwrap();
    let size = upload["chunk_size"].as_u64().unwrap() as usize;
    for (i, chunk) in bytes.chunks(size).enumerate() {
        let (s, v) = put_chunk(client, token, id, i, chunk).await;
        assert_eq!(s, Status::Ok, "{v}");
    }
}

pub async fn commit(
    client: &Client,
    token: &str,
    upload_id: &str,
    body: Value,
    digest: &str,
    if_match: Option<&str>,
) -> (Status, Value) {
    let mut headers = vec![("Content-Digest", digest.to_string())];
    match if_match {
        Some("*") => headers.push(("If-Match", "*".to_string())),
        Some(tag) => headers.push(("If-Match", format!("\"{tag}\""))),
        None => {}
    }
    let url = format!("/api/v1/e2ee/uploads/{upload_id}/commit");
    call(client, token, Method::Post, &url, Some(body), &headers).await
}

/// Upload a new file `name` with `data` into `parent`; returns the file's
/// node and the commit response.
pub async fn upload_new(
    client: &Client,
    account: &Account,
    lib: &Lib,
    parent: &Node,
    name: &str,
    data: &[u8],
) -> (Node, Value) {
    let file = child_of(parent, new_id());
    let blob = encrypt_version(&file, new_id(), data);
    let (s, up) = start_upload(client, account, lib, &blob, blob.bytes.len()).await;
    assert_eq!(s, Status::Ok, "{up}");
    send_all(client, &account.token, &up, &blob.bytes).await;
    let body = json!({
        "version": version_json(account, &blob, None),
        "entry": new_file_json(parent, &file, name),
    });
    let (s, v) = commit(
        client,
        &account.token,
        up["upload_id"].as_str().unwrap(),
        body,
        &blob.digest(),
        None,
    )
    .await;
    assert_eq!(s, Status::Ok, "{v}");
    (file, v)
}

/// Upload a new version of `file`, based on `previous`, with `If-Match`.
pub async fn upload_version(
    client: &Client,
    account: &Account,
    lib: &Lib,
    file: &Node,
    data: &[u8],
    if_match: Option<&str>,
    previous: Option<Id>,
) -> (Status, Value) {
    let blob = encrypt_version(file, new_id(), data);
    let (s, up) = start_upload(client, account, lib, &blob, blob.bytes.len()).await;
    assert_eq!(s, Status::Ok, "{up}");
    send_all(client, &account.token, &up, &blob.bytes).await;
    let body = json!({ "version": version_json(account, &blob, previous) });
    commit(
        client,
        &account.token,
        up["upload_id"].as_str().unwrap(),
        body,
        &blob.digest(),
        if_match,
    )
    .await
}

/// Download a version's blob and open it with the root key, checking that
/// the header names what was asked for.
pub async fn download(client: &Client, account: &Account, lib: &Lib, version: &Value) -> Vec<u8> {
    let id = version["id"].as_str().unwrap();
    let raw = get_raw(
        client,
        &account.token,
        &format!("/api/v1/e2ee/versions/{id}/blob"),
        None,
    )
    .await;
    assert_eq!(raw.status, Status::Ok);
    assert_eq!(
        raw.repr_digest.unwrap(),
        format!("sha-256=:{}:", b(&sha(&raw.bytes)))
    );
    let (entry, version_id) = match version["source_version_id"].as_str() {
        Some(src) => (
            version["source_entry_id"].as_str().unwrap().to_string(),
            src.to_string(),
        ),
        None => (
            version["entry_id"].as_str().unwrap().to_string(),
            id.to_string(),
        ),
    };
    let header = Header::parse(&raw.bytes).unwrap();
    let vk = unwrap_chain(header.chain(), &lib.root.key).unwrap();
    let want = BlobRef::content(Id::parse(&entry).unwrap(), Id::parse(&version_id).unwrap());
    decrypt(&raw.bytes, &vk, &want).unwrap().1.to_vec()
}

/// The version key of a version, unwrapped from its blob's chain with the
/// root key (what a client does to copy or restore it).
pub async fn version_key(client: &Client, account: &Account, lib: &Lib, version: &Value) -> Key {
    let id = version["id"].as_str().unwrap();
    let raw = get_raw(
        client,
        &account.token,
        &format!("/api/v1/e2ee/versions/{id}/blob"),
        None,
    )
    .await;
    let header = Header::parse(&raw.bytes).unwrap();
    unwrap_chain(header.chain(), &lib.root.key).unwrap()
}

/// Bytes that don't compress or repeat.
pub fn data(len: usize, seed: u8) -> Vec<u8> {
    let mut out = Vec::with_capacity(len);
    let mut x = u32::from(seed).wrapping_mul(2_654_435_761).wrapping_add(1);
    for _ in 0..len {
        x ^= x << 13;
        x ^= x >> 17;
        x ^= x << 5;
        out.push((x >> 3) as u8);
    }
    out
}
