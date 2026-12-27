//! The tree of an E2EE library: entries, key versions, and the keyless
//! checks every write goes through (e2ee.md §4.3, §4.4, §5.5, §6).
//!
//! The server never opens a key. What it checks, from stored columns:
//!
//! - **Records.** Every key version is a kind 2 chain record naming the
//!   node and its parent; the bytes are kept and compared byte for byte with
//!   blob headers.
//! - **Current path** ([`check_current`]). A key version a write uses must be
//!   wrapped under the node's *current* parent, by a key version that is
//!   current in turn, up to the root at the library's epoch, and every key
//!   on the way must have been made in that epoch (§4.4). A version made
//!   under a former parent (before a move) doesn't count: the client adds a
//!   new one first (`POST …/keys`).
//! - **Names.** `enc_name` has the shape of §4.10 and was made under a
//!   current key version of the parent; `name_mac` is 32 bytes and unique
//!   among the live entries of the folder (§6.2).

use irondrive_crypto::error::Field;
use irondrive_crypto::format::chain::{ChainKind, ChainRecord};
use irondrive_crypto::Error as CryptoError;
use rocket::http::Status;
use serde::{Deserialize, Serialize};
use sqlx::SqliteConnection;

use super::library::{LibraryRow, CONTAINER};
use super::{b64, coded, invalid, malformed};
use crate::errors::AppError;

pub const FILE: &str = "file";
pub const FOLDER: &str = "folder";

/// Folder depth below the root: chains hold at most 64 records (§5.2).
pub const MAX_DEPTH: usize = 61;

/// `enc_name` lengths (§4.10): salt, nonce, 32 to 256 padded bytes, tag.
const ENC_NAME_MIN: usize = 16 + 12 + 32 + 16;
const ENC_NAME_MAX: usize = 16 + 12 + 256 + 16;

/// Where entries live: an E2EE library (spaces come with slice 5).
#[derive(Debug, Clone)]
pub struct Container {
    pub id: String,
    pub epoch: i64,
    /// The account whose quota pays for it.
    pub owner_id: String,
}

impl Container {
    pub fn library(row: &LibraryRow) -> Self {
        Container {
            id: row.id.clone(),
            epoch: row.epoch,
            owner_id: row.user_id.clone(),
        }
    }

    fn epoch_u32(&self) -> u32 {
        u32::try_from(self.epoch).unwrap_or(u32::MAX)
    }
}

#[derive(Debug, Clone, sqlx::FromRow)]
pub struct EntryRow {
    pub id: String,
    pub container_type: String,
    pub container_id: String,
    pub parent_id: String,
    pub kind: String,
    pub enc_name: Vec<u8>,
    pub name_key_version: i64,
    pub name_mac: Vec<u8>,
    pub current_version_id: Option<String>,
    pub revision: i64,
    pub created_by: Option<String>,
    pub created_at: String,
    pub deleted_at: Option<String>,
}

impl EntryRow {
    pub fn is_folder(&self) -> bool {
        self.kind == FOLDER
    }

    /// Files: the current version ID (§14). Folders: their revision, which
    /// changes with anything below them.
    pub fn etag(&self) -> String {
        match (&self.current_version_id, self.is_folder()) {
            (Some(v), false) => v.clone(),
            _ => format!("r{}", self.revision),
        }
    }
}

pub const ENTRY_COLUMNS: &str = "id, container_type, container_id, parent_id, kind, enc_name, \
     name_key_version, name_mac, current_version_id, revision, created_by, created_at, deleted_at";

pub async fn entry<'c, E>(db: E, id: &str) -> Result<Option<EntryRow>, AppError>
where
    E: sqlx::Executor<'c, Database = sqlx::Sqlite>,
{
    Ok(sqlx::query_as::<_, EntryRow>(sqlx::AssertSqlSafe(format!(
        "SELECT {ENTRY_COLUMNS} FROM e2ee_entries WHERE id = ?"
    )))
    .bind(id)
    .fetch_optional(db)
    .await?)
}

/// An entry of `container`, or `404`.
pub async fn entry_in(
    conn: &mut SqliteConnection,
    container: &Container,
    id: &str,
) -> Result<EntryRow, AppError> {
    entry(&mut *conn, id)
        .await?
        .filter(|e| e.container_type == CONTAINER && e.container_id == container.id)
        .ok_or(AppError::NotFound)
}

#[derive(Debug, Clone, sqlx::FromRow)]
pub struct NodeKeyRow {
    pub node_id: String,
    pub key_version: i64,
    pub parent_id: String,
    pub parent_key_version: i64,
    pub epoch: i64,
    pub record: Vec<u8>,
}

pub async fn node_keys<'c, E>(db: E, node_id: &str) -> Result<Vec<NodeKeyRow>, AppError>
where
    E: sqlx::Executor<'c, Database = sqlx::Sqlite>,
{
    Ok(sqlx::query_as::<_, NodeKeyRow>(
        "SELECT node_id, key_version, parent_id, parent_key_version, epoch, record
         FROM e2ee_node_keys WHERE node_id = ? ORDER BY key_version",
    )
    .bind(node_id)
    .fetch_all(db)
    .await?)
}

async fn node_key(
    conn: &mut SqliteConnection,
    node_id: &str,
    version: u32,
) -> Result<Option<NodeKeyRow>, AppError> {
    Ok(sqlx::query_as::<_, NodeKeyRow>(
        "SELECT node_id, key_version, parent_id, parent_key_version, epoch, record
         FROM e2ee_node_keys WHERE node_id = ? AND key_version = ?",
    )
    .bind(node_id)
    .bind(i64::from(version))
    .fetch_optional(&mut *conn)
    .await?)
}

/// The newest key version of a node (0 if it has none).
pub async fn latest_key_version(
    conn: &mut SqliteConnection,
    node_id: &str,
) -> Result<u32, AppError> {
    let v: i64 = sqlx::query_scalar(
        "SELECT COALESCE(MAX(key_version), 0) FROM e2ee_node_keys WHERE node_id = ?",
    )
    .bind(node_id)
    .fetch_one(&mut *conn)
    .await?;
    Ok(u32::try_from(v).unwrap_or(0))
}

/// A key version as [`find_key`] finds it.
struct FoundKey {
    parent_id: String,
    parent_key_version: u32,
    epoch: i64,
    record: Vec<u8>,
}

/// A key version as the database has it, or as a record sent in the same
/// request (`extra`), which then counts as made in the current epoch.
async fn find_key(
    conn: &mut SqliteConnection,
    container: &Container,
    node: &str,
    version: u32,
    extra: &[ChainRecord],
) -> Result<Option<FoundKey>, AppError> {
    if let Some(r) = extra
        .iter()
        .find(|r| r.child_id.to_hyphenated() == node && r.child_key_version == version)
    {
        return Ok(Some(FoundKey {
            parent_id: r.parent_id.to_hyphenated(),
            parent_key_version: r.parent_key_version,
            epoch: container.epoch,
            record: r.to_bytes().to_vec(),
        }));
    }
    Ok(node_key(conn, node, version).await?.map(|k| FoundKey {
        parent_id: k.parent_id,
        parent_key_version: u32::try_from(k.parent_key_version).unwrap_or(u32::MAX),
        epoch: k.epoch,
        record: k.record,
    }))
}

pub fn stale_key() -> AppError {
    coded(
        Status::Conflict,
        "stale_key",
        "A key on the way to this item is out of date. Reload and try again.",
    )
}

pub fn in_trash() -> AppError {
    coded(
        Status::Conflict,
        "in_trash",
        "This folder is in the trash. Restore it first.",
    )
}

pub fn chain_mismatch() -> AppError {
    invalid("key chain", CryptoError::Mismatch(Field::KeyChain))
}

/// Check that version `version` of `node`, whose parent is `parent`, is
/// current: see the module docs. `node` may be an entry this request is
/// creating (its key then comes from `extra`).
pub async fn check_current(
    conn: &mut SqliteConnection,
    container: &Container,
    node: &str,
    parent: &str,
    version: u32,
    extra: &[ChainRecord],
) -> Result<(), AppError> {
    let (mut node, mut parent, mut version) = (node.to_string(), parent.to_string(), version);
    for _ in 0..=MAX_DEPTH + 1 {
        if node == container.id {
            return if version == container.epoch_u32() {
                Ok(())
            } else {
                Err(stale_key())
            };
        }
        let key = find_key(conn, container, &node, version, extra)
            .await?
            .ok_or_else(|| malformed("key_version"))?;
        if key.parent_id != parent || key.epoch != container.epoch {
            return Err(stale_key());
        }
        if parent != container.id {
            let up = entry_in(conn, container, &parent).await?;
            if !up.is_folder() {
                return Err(malformed("parent_id"));
            }
            if up.deleted_at.is_some() {
                return Err(in_trash());
            }
            node = parent;
            parent = up.parent_id;
        } else {
            node = parent.clone();
        }
        version = key.parent_key_version;
    }
    Err(malformed("key_version"))
}

/// `parent` is the root or a live folder of `container`, not below
/// anything in the trash.
pub async fn check_live_folder(
    conn: &mut SqliteConnection,
    container: &Container,
    parent: &str,
) -> Result<(), AppError> {
    let mut at = parent.to_string();
    for _ in 0..=MAX_DEPTH + 1 {
        if at == container.id {
            return Ok(());
        }
        let e = entry_in(conn, container, &at).await?;
        if !e.is_folder() {
            return Err(AppError::Validation("This isn't a folder.".into()));
        }
        if e.deleted_at.is_some() {
            return Err(in_trash());
        }
        at = e.parent_id;
    }
    Err(AppError::Internal("E2EE folders nest too deep".into()))
}

/// Folders between `folder` and the root (`folder` included), nearest
/// first. For depth limits and moves into oneself.
pub async fn ancestors(
    conn: &mut SqliteConnection,
    container: &Container,
    folder: &str,
) -> Result<Vec<String>, AppError> {
    let mut out = Vec::new();
    let mut at = folder.to_string();
    while at != container.id {
        if out.len() > MAX_DEPTH + 1 {
            return Err(AppError::Internal("E2EE folders nest too deep".into()));
        }
        let e = entry_in(conn, container, &at).await?;
        out.push(at);
        at = e.parent_id;
    }
    Ok(out)
}

/// Parse a chain record from a request.
pub fn parse_record(field: &str, bytes: &[u8]) -> Result<ChainRecord, AppError> {
    ChainRecord::parse(bytes).map_err(|_| malformed(field))
}

/// A new key version: `record` wraps `node` at `version` under a current
/// key version of `parent`.
pub async fn check_new_key(
    conn: &mut SqliteConnection,
    container: &Container,
    record: &ChainRecord,
    node: &str,
    version: u32,
    parent: &str,
    extra: &[ChainRecord],
) -> Result<(), AppError> {
    if record.kind != ChainKind::NodeKey
        || record.child_id.to_hyphenated() != node
        || record.child_key_version != version
        || record.parent_id.to_hyphenated() != parent
    {
        return Err(malformed("key"));
    }
    if parent == container.id {
        return if record.parent_key_version == container.epoch_u32() {
            Ok(())
        } else {
            Err(stale_key())
        };
    }
    let up = entry_in(conn, container, parent).await?;
    check_current(
        conn,
        container,
        parent,
        &up.parent_id,
        record.parent_key_version,
        extra,
    )
    .await
}

pub async fn insert_key(
    conn: &mut SqliteConnection,
    container: &Container,
    record: &ChainRecord,
) -> Result<(), AppError> {
    let done = sqlx::query(
        "INSERT INTO e2ee_node_keys (node_id, key_version, parent_id, parent_key_version, epoch, record)
         VALUES (?, ?, ?, ?, ?, ?) ON CONFLICT DO NOTHING",
    )
    .bind(record.child_id.to_hyphenated())
    .bind(i64::from(record.child_key_version))
    .bind(record.parent_id.to_hyphenated())
    .bind(i64::from(record.parent_key_version))
    .bind(container.epoch)
    .bind(record.to_bytes().to_vec())
    .execute(&mut *conn)
    .await?;
    if done.rows_affected() != 1 {
        return Err(super::changed_meanwhile());
    }
    Ok(())
}

/// The kind 2 records of a blob's chain equal the stored key versions (or
/// the ones this request adds), the chain ends at the root in the current
/// epoch, and the path it takes is current. Returns the file key version
/// the version key is wrapped under.
pub async fn check_chain(
    conn: &mut SqliteConnection,
    container: &Container,
    entry_id: &str,
    entry_parent: &str,
    chain: &[ChainRecord],
    extra: &[ChainRecord],
) -> Result<u32, AppError> {
    let (Some(first), Some(last)) = (chain.first(), chain.last()) else {
        return Err(chain_mismatch());
    };
    if chain.len() < 2 || first.parent_id.to_hyphenated() != entry_id {
        return Err(chain_mismatch());
    }
    for r in &chain[1..] {
        let stored = find_key(
            conn,
            container,
            &r.child_id.to_hyphenated(),
            r.child_key_version,
            extra,
        )
        .await?
        .ok_or_else(chain_mismatch)?;
        if stored.record != r.to_bytes() {
            return Err(chain_mismatch());
        }
    }
    if last.parent_id.to_hyphenated() != container.id {
        return Err(chain_mismatch());
    }
    // Every record this request adds has to be on the chain.
    for e in extra {
        if !chain[1..].contains(e) {
            return Err(malformed("keys"));
        }
    }
    check_current(
        conn,
        container,
        entry_id,
        entry_parent,
        first.parent_key_version,
        extra,
    )
    .await?;
    Ok(first.parent_key_version)
}

/// An encrypted name in a request (§6.1, §6.2).
#[derive(Debug, Clone, Deserialize)]
pub struct NameIn {
    #[serde(with = "b64")]
    pub enc_name: Vec<u8>,
    pub name_key_version: u32,
    #[serde(with = "b64")]
    pub name_mac: Vec<u8>,
}

impl NameIn {
    /// Shapes, and the key version is current for `parent`.
    pub async fn check(
        &self,
        conn: &mut SqliteConnection,
        container: &Container,
        parent: &str,
    ) -> Result<(), AppError> {
        let n = self.enc_name.len();
        if !(ENC_NAME_MIN..=ENC_NAME_MAX).contains(&n) || (n - ENC_NAME_MIN) % 32 != 0 {
            return Err(malformed("enc_name"));
        }
        if self.name_mac.len() != 32 {
            return Err(malformed("name_mac"));
        }
        if parent == container.id {
            return if self.name_key_version == container.epoch_u32() {
                Ok(())
            } else {
                Err(stale_key())
            };
        }
        let up = entry_in(conn, container, parent).await?;
        check_current(
            conn,
            container,
            parent,
            &up.parent_id,
            self.name_key_version,
            &[],
        )
        .await
    }
}

/// The live entry called `name_mac` in `parent`, if any.
pub async fn name_taken(
    conn: &mut SqliteConnection,
    parent: &str,
    name_mac: &[u8],
    except: Option<&str>,
) -> Result<Option<String>, AppError> {
    Ok(sqlx::query_scalar(
        "SELECT id FROM e2ee_entries
         WHERE parent_id = ? AND name_mac = ? AND deleted_at IS NULL AND id != ?",
    )
    .bind(parent)
    .bind(name_mac)
    .bind(except.unwrap_or(""))
    .fetch_optional(&mut *conn)
    .await?)
}

/// `409 name_taken`, with the entry that has the name.
pub fn name_taken_error(existing: &str) -> AppError {
    AppError::Detailed {
        status: Status::Conflict,
        code: "name_taken",
        message: "Something with this name is already there.".into(),
        details: serde_json::json!({ "existing_id": existing }),
    }
}

/// A change to `id` (an entry, or the root): its revision and every folder
/// above it go up, so folder etags change with their contents.
pub async fn touch(
    conn: &mut SqliteConnection,
    container: &Container,
    id: &str,
) -> Result<(), AppError> {
    sqlx::query(
        "WITH RECURSIVE up(id, depth) AS (
             SELECT ?1, 0
             UNION ALL
             SELECT e.parent_id, up.depth + 1 FROM e2ee_entries e JOIN up ON e.id = up.id
             WHERE up.depth < 70
         )
         UPDATE e2ee_entries SET revision = revision + 1 WHERE id IN (SELECT id FROM up)",
    )
    .bind(id)
    .execute(&mut *conn)
    .await?;
    sqlx::query("UPDATE e2ee_libraries SET revision = revision + 1 WHERE id = ?")
        .bind(&container.id)
        .execute(&mut *conn)
        .await?;
    Ok(())
}
