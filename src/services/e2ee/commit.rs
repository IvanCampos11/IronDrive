//! Committing an E2EE upload (e2ee.md §5.5, §7.1, §7.2).
//!
//! First the staged chunks are assembled into one blob: they're checked as
//! a stream ([`BlobChecker`]: the header parses, its IDs and metadata are the
//! request's, the length the server counted is the declared size and a
//! valid chunk layout, the SHA-256 is the `Content-Digest`), then written to
//! the blob store, which checks length and hash again as it writes and
//! returns once the object is durable. The blob gets its row and the session
//! points at it, so a commit refused later (`409 name_taken`) can be retried
//! without uploading again.
//!
//! Then one transaction checks everything against the database (the chain
//! records equal the stored key versions and take the current path, the
//! author's signature over the version record, names) and adds the key
//! versions, the entry for a new file and the version. With a matching
//! `If-Match` the version becomes current; otherwise it's stored as a
//! conflict version and the answer is `412` with both version IDs. An E2EE
//! version commit without `If-Match` is `428`. Nothing is ever overwritten.

use std::path::PathBuf;

use irondrive_crypto::check::{BlobChecker, BlobKind, Expected};
use irondrive_crypto::format::chain::ChainRecord;
use irondrive_crypto::format::header::Header;
use irondrive_crypto::format::{MAX_ENC_META_LEN, MIN_ENC_META_LEN, PREFIX_LEN};
use irondrive_crypto::records::VersionRecord;
use rocket::futures::stream::{self, StreamExt};
use rocket::http::Status;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use sqlx::SqliteConnection;
use tokio::io::AsyncReadExt;

use super::library::{self, CONTAINER};
use super::tree::{self, Container, NameIn};
use super::uploads::{self, UploadRow, ASSEMBLED, COMMITTED, UPLOADING};
use super::views::{self, EntryOut, VersionOut};
use super::{account, b64, coded, invalid, malformed, parse_id, parse_opt_id, records};
use crate::config::AppConfig;
use crate::db::DbPool;
use crate::errors::AppError;
use crate::services::blobs::{self, BlobStore, Reader};
use crate::services::changes;
use crate::services::conditions::{Precondition, Tags};

#[derive(Debug, Clone, Deserialize)]
pub struct VersionIn {
    /// The kind 1 chain record, as the first record of the blob's chain.
    #[serde(with = "b64")]
    pub key_record: Vec<u8>,
    #[serde(with = "b64")]
    pub enc_meta: Vec<u8>,
    #[serde(default)]
    pub previous_version_id: Option<String>,
    /// The device that wrote it (`null` for a browser session).
    #[serde(default)]
    pub device_id: Option<String>,
    /// The author's account key over the version record (§7.6).
    #[serde(with = "b64")]
    pub author_sig: Vec<u8>,
}

/// The entry a first commit creates.
#[derive(Debug, Clone, Deserialize)]
pub struct NewFileIn {
    pub parent_id: String,
    #[serde(flatten)]
    pub name: NameIn,
    /// Key version 1 of the file key, under the parent's key.
    #[serde(with = "b64")]
    pub key: Vec<u8>,
}

#[derive(Debug, Clone, Deserialize)]
pub struct CommitRequest {
    pub version: VersionIn,
    #[serde(default)]
    pub entry: Option<NewFileIn>,
    /// New key versions on the path, top-down (after a move, §4.4).
    #[serde(default)]
    pub keys: Vec<String>,
}

#[derive(Debug, Clone, Serialize)]
pub struct Committed {
    pub entry: EntryOut,
    pub version: VersionOut,
}

/// The SHA-256 from a `Content-Digest: sha-256=:<base64>:` header (RFC 9530).
pub fn parse_digest(header: Option<&str>) -> Result<[u8; 32], AppError> {
    let missing = || {
        coded(
            Status::BadRequest,
            "digest_required",
            "Send the blob's SHA-256 in a Content-Digest header (sha-256=:…:).",
        )
    };
    let header = header.ok_or_else(missing)?;
    for item in header.split(',') {
        let Some((alg, value)) = item.trim().split_once('=') else {
            continue;
        };
        if !alg.trim().eq_ignore_ascii_case("sha-256") {
            continue;
        }
        let value = value.trim().trim_matches(':');
        let bytes = b64::decode(value).ok_or_else(missing)?;
        return bytes.try_into().map_err(|_| missing());
    }
    Err(missing())
}

/// E2EE writes to an entry need `If-Match` with a real etag: `*` would
/// write over whatever is there (storage-safety §5.5).
pub fn require_if_match(precondition: &Precondition) -> Result<(), AppError> {
    match &precondition.if_match {
        Some(Tags::List(_)) => Ok(()),
        _ => Err(precondition_required()),
    }
}

pub fn precondition_required() -> AppError {
    coded(
        Status::PreconditionRequired,
        "precondition_required",
        "Send If-Match with the version your change is based on.",
    )
}

/// The author's signing key: their current bundle.
pub async fn author_key(
    conn: &mut SqliteConnection,
    user_id: &str,
) -> Result<(i64, irondrive_crypto::sign::VerifyingKey), AppError> {
    let account = account::find(&mut *conn, user_id)
        .await?
        .ok_or_else(super::not_set_up)?;
    let bundle = records::bundle(&mut *conn, user_id, account.key_version).await?;
    Ok((account.key_version, bundle.signing_key()?))
}

struct Staged {
    blob_id: String,
    header: Header,
    len: u64,
    sha256: [u8; 32],
}

/// Check the staged chunks as one blob and store it.
async fn assemble(
    pool: &DbPool,
    config: &AppConfig,
    store: &dyn BlobStore,
    row: &UploadRow,
    expected: &Expected<'_>,
) -> Result<Staged, AppError> {
    let files = uploads::chunk_files(pool, config, row).await?;
    let mut checker = BlobChecker::with_limit(expected.declared_len);
    for (path, sha) in &files {
        let bytes = tokio::fs::read(path).await?;
        if hex::encode(Sha256::digest(&bytes)) != *sha {
            return Err(AppError::Internal(format!(
                "A staged chunk of upload {} changed on disk",
                row.id
            )));
        }
        checker.update(&bytes).map_err(|e| invalid("blob", e))?;
    }
    let checked = checker.finish(expected).map_err(|e| invalid("blob", e))?;

    let blob_id = uuid::Uuid::new_v4().to_string();
    let key = blobs::content_key(&blob_id);
    let paths: Vec<PathBuf> = files.into_iter().map(|(p, _)| p).collect();
    let chunks = stream::iter(paths)
        .then(|p| async move { tokio::fs::read(p).await.map(bytes::Bytes::from) });
    let reader: Reader = Box::pin(tokio_util::io::StreamReader::new(chunks));
    store
        .put(&key, reader, checked.len, checked.sha256)
        .await
        .map_err(|e| AppError::Internal(format!("Storing a blob failed: {e}")))?;

    let mut tx = pool.begin().await?;
    sqlx::query(
        "INSERT INTO blobs (id, store, key, kind, owner_type, owner_id, size, sha256)
         VALUES (?, ?, ?, 'content', ?, ?, ?, ?)",
    )
    .bind(&blob_id)
    .bind(store.name())
    .bind(&key)
    .bind(CONTAINER)
    .bind(&row.container_id)
    .bind(i64::try_from(checked.len).map_err(|_| malformed("size"))?)
    .bind(blobs::sha256_hex(&checked.sha256))
    .execute(&mut *tx)
    .await?;
    let done = sqlx::query(sqlx::AssertSqlSafe(format!(
        "UPDATE e2ee_uploads SET state = '{ASSEMBLED}', blob_id = ?
         WHERE id = ? AND state = '{UPLOADING}'"
    )))
    .bind(&blob_id)
    .bind(&row.id)
    .execute(&mut *tx)
    .await?;
    if done.rows_affected() != 1 {
        drop(tx);
        // Nobody knows this object: it's ours to remove.
        let _ = store.delete(&key).await;
        return Err(AppError::Conflict(
            "This upload changed meanwhile. Reload it.".into(),
        ));
    }
    tx.commit().await?;
    uploads::remove_staging(config, &row.id).await;
    Ok(Staged {
        blob_id,
        header: checked.header,
        len: checked.len,
        sha256: checked.sha256,
    })
}

/// A blob assembled by an earlier attempt: its header is checked again
/// against this request.
async fn staged(
    pool: &DbPool,
    store: &dyn BlobStore,
    row: &UploadRow,
    expected: &Expected<'_>,
) -> Result<Staged, AppError> {
    let blob_id = row
        .blob_id
        .clone()
        .ok_or_else(|| AppError::Internal("Assembled upload without a blob".into()))?;
    let (key, size, sha): (String, i64, String) =
        sqlx::query_as("SELECT key, size, sha256 FROM blobs WHERE id = ?")
            .bind(&blob_id)
            .fetch_one(pool)
            .await?;
    let sha256: [u8; 32] = hex::decode(&sha)
        .ok()
        .and_then(|b| b.try_into().ok())
        .ok_or_else(|| AppError::Internal("Stored blob hash isn't hex".into()))?;
    let len = u64::try_from(size).unwrap_or(0);
    if len != expected.declared_len {
        return Err(invalid(
            "blob",
            irondrive_crypto::Error::Mismatch(irondrive_crypto::error::Field::Length),
        ));
    }
    if sha256 != expected.content_digest {
        return Err(invalid(
            "blob",
            irondrive_crypto::Error::Mismatch(irondrive_crypto::error::Field::Digest),
        ));
    }
    let header = read_header(store, &key).await?;
    irondrive_crypto::check::check_header(&header, expected).map_err(|e| invalid("blob", e))?;
    Ok(Staged {
        blob_id,
        header,
        len,
        sha256,
    })
}

/// Read and parse the header of a stored blob.
pub async fn read_header(store: &dyn BlobStore, key: &str) -> Result<Header, AppError> {
    let failed = |e: std::io::Error| AppError::Internal(format!("Reading a blob failed: {e}"));
    let mut prefix = vec![0u8; PREFIX_LEN];
    store
        .read(key, 0, Some(PREFIX_LEN as u64))
        .await
        .map_err(failed)?
        .read_exact(&mut prefix)
        .await
        .map_err(failed)?;
    let len = Header::header_len(&prefix).map_err(|e| invalid("blob", e))?;
    let mut head = vec![0u8; len];
    store
        .read(key, 0, Some(len as u64))
        .await
        .map_err(failed)?
        .read_exact(&mut head)
        .await
        .map_err(failed)?;
    Header::parse(&head).map_err(|e| invalid("blob", e))
}

/// New key versions sent with a write, checked top-down: each one is the
/// next version of an entry on the path, under its current parent.
pub async fn check_keys(
    conn: &mut SqliteConnection,
    container: &Container,
    keys: &[String],
) -> Result<Vec<ChainRecord>, AppError> {
    let mut out: Vec<ChainRecord> = Vec::new();
    for text in keys {
        let bytes = b64::decode(text).ok_or_else(|| malformed("keys"))?;
        let record = tree::parse_record("keys", &bytes)?;
        let node = record.child_id.to_hyphenated();
        if out.iter().any(|r| r.child_id == record.child_id) {
            return Err(malformed("keys"));
        }
        let parent = tree::entry_in(conn, container, &node).await?.parent_id;
        let next = tree::latest_key_version(conn, &node).await? + 1;
        tree::check_new_key(conn, container, &record, &node, next, &parent, &out).await?;
        out.push(record);
    }
    Ok(out)
}

/// What the transport layer adds to a commit.
pub struct CommitContext<'a> {
    pub user_id: &'a str,
    /// The device whose token sent the request.
    pub device_id: Option<&'a str>,
    pub digest: [u8; 32],
    pub precondition: &'a Precondition,
}

pub async fn commit(
    pool: &DbPool,
    config: &AppConfig,
    store: &dyn BlobStore,
    ctx: &CommitContext<'_>,
    upload_id: &str,
    req: &CommitRequest,
) -> Result<Committed, AppError> {
    let row = uploads::open_session(pool, ctx.user_id, upload_id).await?;
    let lib = library::find(pool, &row.container_id)
        .await?
        .filter(|l| l.user_id == ctx.user_id)
        .ok_or(AppError::NotFound)?;
    let container = Container::library(&lib);
    // A new version of an existing file needs If-Match: refuse before
    // anything is assembled.
    if tree::entry(pool, &row.entry_id).await?.is_some() {
        require_if_match(ctx.precondition)?;
    }
    let (entry_id, version_id) = (
        parse_id("entry_id", &row.entry_id)?,
        parse_id("version_id", &row.version_id)?,
    );
    let v = &req.version;
    if !(MIN_ENC_META_LEN..=MAX_ENC_META_LEN).contains(&v.enc_meta.len()) {
        return Err(malformed("enc_meta"));
    }
    let device = parse_opt_id("device_id", v.device_id.as_deref())?;
    if !device.is_nil() && Some(device.to_hyphenated().as_str()) != ctx.device_id {
        return Err(malformed("device_id"));
    }
    let previous = match &v.previous_version_id {
        Some(p) => Some(parse_id("previous_version_id", p)?),
        None => None,
    };
    let key_record = tree::parse_record("key_record", &v.key_record)?;
    let expected = Expected {
        entry_id,
        version_id,
        kind: BlobKind::Content,
        enc_meta: &v.enc_meta,
        declared_len: u64::try_from(row.size).unwrap_or(0),
        content_digest: ctx.digest,
    };
    let blob = match row.state.as_str() {
        UPLOADING => assemble(pool, config, store, &row, &expected).await?,
        _ => staged(pool, store, &row, &expected).await?,
    };
    let chain = blob.header.chain();
    if chain.first() != Some(&key_record) {
        return Err(tree::chain_mismatch());
    }
    let (author_kv, author) = author_key(&mut *pool.acquire().await?, ctx.user_id).await?;
    let signed = VersionRecord {
        entry_id,
        version_id,
        previous_version_id: previous,
        ciphertext_sha256: blob.sha256,
        meta_sha256: Sha256::digest(&v.enc_meta).into(),
        device_id: device,
        source_version_id: None,
    };
    author
        .verify(&signed.encode(), &v.author_sig)
        .map_err(|e| invalid("author_sig", e))?;

    let entry_id = entry_id.to_hyphenated();
    let mut tx = pool.begin().await?;
    let taken = sqlx::query(sqlx::AssertSqlSafe(format!(
        "UPDATE e2ee_uploads SET state = '{COMMITTED}', blob_id = NULL
         WHERE id = ? AND state = '{ASSEMBLED}' AND blob_id = ?"
    )))
    .bind(&row.id)
    .bind(&blob.blob_id)
    .execute(&mut *tx)
    .await?;
    if taken.rows_affected() != 1 {
        return Err(AppError::Conflict(
            "This upload was committed or cancelled meanwhile.".into(),
        ));
    }
    let existing = tree::entry(&mut *tx, &entry_id).await?;
    let (file_key_version, state) = match &existing {
        Some(e) => {
            if req.entry.is_some() || e.container_id != container.id || e.is_folder() {
                return Err(malformed("entry"));
            }
            if e.deleted_at.is_some() {
                return Err(tree::in_trash());
            }
            require_if_match(ctx.precondition)?;
            tree::check_live_folder(&mut tx, &container, &e.parent_id).await?;
            let extra = check_keys(&mut tx, &container, &req.keys).await?;
            let fv = tree::check_chain(&mut tx, &container, &entry_id, &e.parent_id, chain, &extra)
                .await?;
            for k in &extra {
                tree::insert_key(&mut tx, &container, k).await?;
            }
            let etag = e.etag();
            let ok = ctx.precondition.allows(Some(etag.as_str()));
            (fv, if ok { "ok" } else { "conflict" })
        }
        None => {
            let new = req.entry.as_ref().ok_or_else(|| malformed("entry"))?;
            if !ctx.precondition.allows(None) {
                return Err(AppError::PreconditionFailed(Box::default()));
            }
            let parent = parse_id("entry.parent_id", &new.parent_id)?.to_hyphenated();
            tree::check_live_folder(&mut tx, &container, &parent).await?;
            if parent != container.id
                && tree::ancestors(&mut tx, &container, &parent).await?.len() >= tree::MAX_DEPTH
            {
                return Err(AppError::Validation("Folders nest too deep here.".into()));
            }
            new.name.check(&mut tx, &container, &parent).await?;
            let mut extra = check_keys(&mut tx, &container, &req.keys).await?;
            let file_key = tree::parse_record("entry.key", &new.key)?;
            tree::check_new_key(
                &mut tx, &container, &file_key, &entry_id, 1, &parent, &extra,
            )
            .await?;
            extra.push(file_key);
            let fv =
                tree::check_chain(&mut tx, &container, &entry_id, &parent, chain, &extra).await?;
            if let Some(other) =
                tree::name_taken(&mut tx, &parent, &new.name.name_mac, None).await?
            {
                return Err(tree::name_taken_error(&other));
            }
            sqlx::query(
                "INSERT INTO e2ee_entries (id, container_type, container_id, parent_id, kind,
                     enc_name, name_key_version, name_mac, created_by)
                 VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)",
            )
            .bind(&entry_id)
            .bind(CONTAINER)
            .bind(&container.id)
            .bind(&parent)
            .bind(tree::FILE)
            .bind(&new.name.enc_name)
            .bind(i64::from(new.name.name_key_version))
            .bind(&new.name.name_mac)
            .bind(ctx.user_id)
            .execute(&mut *tx)
            .await?;
            for k in &extra {
                tree::insert_key(&mut tx, &container, k).await?;
            }
            (fv, "ok")
        }
    };
    if let Some(p) = &previous {
        let theirs: Option<String> =
            sqlx::query_scalar("SELECT entry_id FROM e2ee_versions WHERE id = ?")
                .bind(p.to_hyphenated())
                .fetch_optional(&mut *tx)
                .await?;
        if theirs.as_deref() != Some(entry_id.as_str()) {
            return Err(malformed("previous_version_id"));
        }
    }
    let version_id = version_id.to_hyphenated();
    sqlx::query(
        "INSERT INTO e2ee_versions (id, entry_id, blob_id, size, sha256, enc_meta, key_record,
             file_key_version, state, previous_version_id, author_id, author_key_version,
             device_id, author_sig)
         VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
    )
    .bind(&version_id)
    .bind(&entry_id)
    .bind(&blob.blob_id)
    .bind(i64::try_from(blob.len).map_err(|_| malformed("size"))?)
    .bind(blobs::sha256_hex(&blob.sha256))
    .bind(&v.enc_meta)
    .bind(&v.key_record)
    .bind(i64::from(file_key_version))
    .bind(state)
    .bind(previous.map(|p| p.to_hyphenated()))
    .bind(ctx.user_id)
    .bind(author_kv)
    .bind((!device.is_nil()).then(|| device.to_hyphenated()))
    .bind(&v.author_sig)
    .execute(&mut *tx)
    .await?;
    if state == "ok" {
        sqlx::query("UPDATE e2ee_entries SET current_version_id = ? WHERE id = ?")
            .bind(&version_id)
            .bind(&entry_id)
            .execute(&mut *tx)
            .await?;
    }
    tree::touch(&mut tx, &container, &entry_id).await?;
    changes::record_target(
        &mut tx,
        CONTAINER,
        &container.id,
        &entry_id,
        changes::CHANGED,
    )
    .await?;
    let entry = tree::entry(&mut *tx, &entry_id)
        .await?
        .ok_or_else(|| AppError::Internal("Committed entry vanished".into()))?;
    let current = entry.current_version_id.clone();
    let version = views::version(&mut tx, &version_id)
        .await?
        .ok_or_else(|| AppError::Internal("Committed version vanished".into()))?;
    let entry_out = views::entry_out(&mut tx, entry).await?;
    tx.commit().await?;
    changes::wake();

    if state == "conflict" {
        return Err(conflict_error(&entry_out, &version_id));
    }
    Ok(Committed {
        entry: entry_out,
        version: VersionOut::new(version, current.as_deref()),
    })
}

/// `412`: the upload is kept as a conflict version (§7.2).
fn conflict_error(entry: &EntryOut, conflict_version_id: &str) -> AppError {
    AppError::Detailed {
        status: Status::PreconditionFailed,
        code: "precondition_failed",
        message:
            "The file changed since you last saw it. Your upload was kept as a conflict version."
                .into(),
        details: serde_json::json!({
            "current_etag": entry.etag,
            "current_id": entry.id,
            "current_version_id": entry.version.as_ref().map(|v| v.id.clone()),
            "conflict_version_id": conflict_version_id,
        }),
    }
}
