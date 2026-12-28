//! What clients see of E2EE entries and versions. Names are never in
//! plaintext: `name` is always `null`, and `enc_name` comes with the key
//! version that encrypts it (e2ee.md §7.4, §17).

use serde::Serialize;
use sqlx::SqliteConnection;

use super::b64;
use super::library::CONTAINER;
use super::tree::{self, EntryRow, NodeKeyRow};
use crate::errors::AppError;

#[derive(Debug, Clone, sqlx::FromRow)]
pub struct VersionRow {
    pub id: String,
    pub entry_id: String,
    pub blob_id: String,
    pub size: i64,
    pub sha256: String,
    pub enc_meta: Vec<u8>,
    pub key_record: Vec<u8>,
    pub file_key_version: i64,
    pub state: String,
    pub previous_version_id: Option<String>,
    pub source_entry_id: Option<String>,
    pub source_version_id: Option<String>,
    pub author_id: String,
    pub author_key_version: i64,
    pub device_id: Option<String>,
    pub author_sig: Vec<u8>,
    pub created_at: String,
    pub deleted_at: Option<String>,
}

pub const VERSION_COLUMNS: &str = "id, entry_id, blob_id, size, sha256, enc_meta, key_record, \
     file_key_version, state, previous_version_id, source_entry_id, source_version_id, author_id, \
     author_key_version, device_id, author_sig, created_at, deleted_at";

pub async fn version(
    conn: &mut SqliteConnection,
    id: &str,
) -> Result<Option<VersionRow>, AppError> {
    Ok(sqlx::query_as::<_, VersionRow>(sqlx::AssertSqlSafe(format!(
        "SELECT {VERSION_COLUMNS} FROM e2ee_versions WHERE id = ?"
    )))
    .bind(id)
    .fetch_optional(&mut *conn)
    .await?)
}

pub async fn versions_of(
    conn: &mut SqliteConnection,
    entry_id: &str,
) -> Result<Vec<VersionRow>, AppError> {
    Ok(sqlx::query_as::<_, VersionRow>(sqlx::AssertSqlSafe(format!(
        "SELECT {VERSION_COLUMNS} FROM e2ee_versions WHERE entry_id = ? ORDER BY created_at, rowid"
    )))
    .bind(entry_id)
    .fetch_all(&mut *conn)
    .await?)
}

#[derive(Debug, Clone, Serialize)]
pub struct NodeKeyOut {
    pub key_version: i64,
    pub parent_id: String,
    pub parent_key_version: i64,
    pub epoch: i64,
    #[serde(with = "b64")]
    pub record: Vec<u8>,
}

impl From<NodeKeyRow> for NodeKeyOut {
    fn from(k: NodeKeyRow) -> Self {
        NodeKeyOut {
            key_version: k.key_version,
            parent_id: k.parent_id,
            parent_key_version: k.parent_key_version,
            epoch: k.epoch,
            record: k.record,
        }
    }
}

#[derive(Debug, Clone, Serialize)]
pub struct VersionOut {
    pub id: String,
    pub entry_id: String,
    /// Ciphertext bytes (the blob).
    pub size: i64,
    /// Ciphertext SHA-256, lowercase hex.
    pub sha256: String,
    #[serde(with = "b64")]
    pub enc_meta: Vec<u8>,
    /// The kind 1 chain record: this version's key under the file key.
    #[serde(with = "b64")]
    pub key_record: Vec<u8>,
    pub file_key_version: i64,
    /// `ok` or `conflict` (§7.2).
    pub state: String,
    pub current: bool,
    pub previous_version_id: Option<String>,
    /// For a copy or restore: the IDs the blob header has (§7.3).
    pub source_entry_id: Option<String>,
    pub source_version_id: Option<String>,
    pub author_id: String,
    pub author_key_version: i64,
    pub device_id: Option<String>,
    #[serde(with = "b64")]
    pub author_sig: Vec<u8>,
    pub created_at: String,
    pub deleted_at: Option<String>,
}

impl VersionOut {
    pub fn new(v: VersionRow, current: Option<&str>) -> Self {
        VersionOut {
            current: current == Some(v.id.as_str()),
            id: v.id,
            entry_id: v.entry_id,
            size: v.size,
            sha256: v.sha256,
            enc_meta: v.enc_meta,
            key_record: v.key_record,
            file_key_version: v.file_key_version,
            state: v.state,
            previous_version_id: v.previous_version_id,
            source_entry_id: v.source_entry_id,
            source_version_id: v.source_version_id,
            author_id: v.author_id,
            author_key_version: v.author_key_version,
            device_id: v.device_id,
            author_sig: v.author_sig,
            created_at: v.created_at,
            deleted_at: v.deleted_at,
        }
    }
}

/// An entry as clients see it.
#[derive(Debug, Clone, Serialize)]
pub struct EntryOut {
    pub id: String,
    pub container_type: &'static str,
    pub container_id: String,
    pub parent_id: String,
    /// `file` or `folder`.
    pub kind: String,
    /// Always `null`: the name is encrypted (§17, contract item 1).
    pub name: Option<String>,
    #[serde(with = "b64")]
    pub enc_name: Vec<u8>,
    /// The key version of the parent that `enc_name` is encrypted under.
    pub name_key_version: i64,
    #[serde(with = "b64")]
    pub name_mac: Vec<u8>,
    /// The entry's own key versions (folder or file key).
    pub keys: Vec<NodeKeyOut>,
    pub etag: String,
    /// Files: the current version.
    pub version: Option<VersionOut>,
    /// Files: versions stored as conflicts (§7.2), not yet resolved.
    pub conflicts: i64,
    pub created_by: Option<String>,
    pub created_at: String,
    pub deleted_at: Option<String>,
}

pub async fn entry_out(conn: &mut SqliteConnection, row: EntryRow) -> Result<EntryOut, AppError> {
    let keys = tree::node_keys(&mut *conn, &row.id)
        .await?
        .into_iter()
        .map(NodeKeyOut::from)
        .collect();
    let version = match &row.current_version_id {
        Some(id) => version(conn, id)
            .await?
            .map(|v| VersionOut::new(v, Some(id.as_str()))),
        None => None,
    };
    let conflicts: i64 = if row.is_folder() {
        0
    } else {
        sqlx::query_scalar(
            "SELECT COUNT(*) FROM e2ee_versions
             WHERE entry_id = ? AND state = 'conflict' AND deleted_at IS NULL",
        )
        .bind(&row.id)
        .fetch_one(&mut *conn)
        .await?
    };
    let etag = row.etag();
    Ok(EntryOut {
        id: row.id,
        container_type: CONTAINER,
        container_id: row.container_id,
        parent_id: row.parent_id,
        kind: row.kind,
        name: None,
        enc_name: row.enc_name,
        name_key_version: row.name_key_version,
        name_mac: row.name_mac,
        keys,
        etag,
        version,
        conflicts,
        created_by: row.created_by,
        created_at: row.created_at,
        deleted_at: row.deleted_at,
    })
}

/// Live children of a folder (or the root), folders first.
pub async fn children(
    conn: &mut SqliteConnection,
    parent: &str,
) -> Result<Vec<EntryOut>, AppError> {
    let rows = sqlx::query_as::<_, EntryRow>(sqlx::AssertSqlSafe(format!(
        "SELECT {} FROM e2ee_entries WHERE parent_id = ? AND deleted_at IS NULL
         ORDER BY kind DESC, created_at, id",
        tree::ENTRY_COLUMNS
    )))
    .bind(parent)
    .fetch_all(&mut *conn)
    .await?;
    let mut out = Vec::with_capacity(rows.len());
    for row in rows {
        out.push(entry_out(conn, row).await?);
    }
    Ok(out)
}
