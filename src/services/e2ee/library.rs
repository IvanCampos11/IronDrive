//! The end-to-end encrypted personal library (e2ee.md §4.3, §15.3).
//!
//! An account with E2EE gets one, next to its server-encrypted library,
//! which doesn't change. The client makes its root key and wraps it under the
//! account root key (ARK): a kind 2 chain record with child = (library,
//! epoch) and parent = (user, ARK version). Everything below the root uses
//! the same tree as spaces will (`tree`).

use std::collections::BTreeMap;

use irondrive_crypto::format::chain::{ChainKind, ChainRecord};
use rocket::http::Status;
use serde::{Deserialize, Serialize};
use sqlx::SqliteConnection;

use super::account;
use super::{b64, changed_meanwhile, coded, malformed, parse_id, records, slots, NOW};
use crate::db::DbPool;
use crate::errors::AppError;
use crate::services::changes;

/// `container_type` of entries in an E2EE library, and the change feed's
/// target type.
pub const CONTAINER: &str = "e2ee_library";

#[derive(Debug, Clone, sqlx::FromRow)]
pub struct LibraryRow {
    pub id: String,
    pub user_id: String,
    pub epoch: i64,
    pub revision: i64,
    pub created_at: String,
}

const COLUMNS: &str = "id, user_id, epoch, revision, created_at";

pub async fn find_for_user<'c, E>(db: E, user_id: &str) -> Result<Option<LibraryRow>, AppError>
where
    E: sqlx::Executor<'c, Database = sqlx::Sqlite>,
{
    Ok(sqlx::query_as::<_, LibraryRow>(sqlx::AssertSqlSafe(format!(
        "SELECT {COLUMNS} FROM e2ee_libraries WHERE user_id = ?"
    )))
    .bind(user_id)
    .fetch_optional(db)
    .await?)
}

pub async fn find<'c, E>(db: E, id: &str) -> Result<Option<LibraryRow>, AppError>
where
    E: sqlx::Executor<'c, Database = sqlx::Sqlite>,
{
    Ok(sqlx::query_as::<_, LibraryRow>(sqlx::AssertSqlSafe(format!(
        "SELECT {COLUMNS} FROM e2ee_libraries WHERE id = ?"
    )))
    .bind(id)
    .fetch_optional(db)
    .await?)
}

/// The caller's library, or `404 e2ee_no_library`.
pub async fn require(pool: &DbPool, user_id: &str) -> Result<LibraryRow, AppError> {
    find_for_user(pool, user_id).await?.ok_or_else(no_library)
}

pub fn no_library() -> AppError {
    coded(
        Status::NotFound,
        "e2ee_no_library",
        "This account has no end-to-end encrypted library yet.",
    )
}

#[derive(Debug, Clone, Serialize, sqlx::FromRow)]
pub struct RootKeyOut {
    pub epoch: i64,
    pub ark_version: i64,
    #[serde(with = "b64")]
    pub record: Vec<u8>,
}

/// The library as its owner's clients see it.
#[derive(Debug, Clone, Serialize)]
pub struct LibraryOut {
    pub id: String,
    pub epoch: i64,
    /// Changes whenever anything in the library changes.
    pub etag: String,
    pub root_keys: Vec<RootKeyOut>,
    /// Ciphertext bytes stored, trash and older versions included.
    pub stored_bytes: i64,
    pub created_at: String,
}

pub async fn root_keys<'c, E>(db: E, library_id: &str) -> Result<Vec<RootKeyOut>, AppError>
where
    E: sqlx::Executor<'c, Database = sqlx::Sqlite>,
{
    Ok(sqlx::query_as::<_, RootKeyOut>(
        "SELECT epoch, ark_version, record FROM e2ee_library_keys
         WHERE library_id = ? ORDER BY epoch",
    )
    .bind(library_id)
    .fetch_all(db)
    .await?)
}

pub async fn out(pool: &DbPool, row: &LibraryRow) -> Result<LibraryOut, AppError> {
    let stored_bytes: i64 = sqlx::query_scalar(
        "SELECT COALESCE(SUM(size), 0) FROM blobs
         WHERE owner_type = 'e2ee_library' AND owner_id = ? AND released_at IS NULL",
    )
    .bind(&row.id)
    .fetch_one(pool)
    .await?;
    Ok(LibraryOut {
        id: row.id.clone(),
        epoch: row.epoch,
        etag: format!("r{}", row.revision),
        root_keys: root_keys(pool, &row.id).await?,
        stored_bytes,
        created_at: row.created_at.clone(),
    })
}

#[derive(Debug, Clone, Deserialize)]
pub struct CreateRequest {
    pub id: String,
    /// Epoch 1 of the root key under the current ARK (117 bytes).
    #[serde(with = "b64")]
    pub root_key: Vec<u8>,
}

/// Parse a root key record for `library_id` at `epoch` under `ark_version`.
fn root_record(
    field: &str,
    bytes: &[u8],
    library_id: &str,
    user_id: &str,
    epoch: u32,
    ark_version: u32,
) -> Result<ChainRecord, AppError> {
    let record = ChainRecord::parse(bytes).map_err(|_| malformed(field))?;
    let library = parse_id(field, library_id)?;
    let user = records::user_id(user_id)?;
    if record.kind != ChainKind::NodeKey
        || record.child_id != library
        || record.child_key_version != epoch
        || record.parent_id != user
    {
        return Err(malformed(field));
    }
    if record.parent_key_version != ark_version {
        return Err(changed_meanwhile());
    }
    Ok(record)
}

/// Create the caller's library with epoch 1 of its root key.
pub async fn create(
    pool: &DbPool,
    user_id: &str,
    req: &CreateRequest,
) -> Result<LibraryOut, AppError> {
    let account = account::find(pool, user_id)
        .await?
        .ok_or_else(super::not_set_up)?;
    let id = parse_id("id", &req.id)?;
    if id.is_nil() {
        return Err(malformed("id"));
    }
    let id = id.to_hyphenated();
    let record = root_record(
        "root_key",
        &req.root_key,
        &id,
        user_id,
        1,
        account.ark_version_u32()?,
    )?;

    let mut tx = pool.begin().await?;
    // The ARK the record was made under is still current: a rotation that
    // lands first makes this 409 instead of storing a key nobody can open.
    slots::lock_ark(&mut tx, user_id, account.ark_version).await?;
    if find_for_user(&mut *tx, user_id).await?.is_some() {
        return Err(AppError::Conflict(
            "This account already has an end-to-end encrypted library.".into(),
        ));
    }
    let taken: Option<i64> = sqlx::query_scalar(
        "SELECT 1 FROM e2ee_entries WHERE id = ?1
         UNION ALL SELECT 1 FROM e2ee_libraries WHERE id = ?1",
    )
    .bind(&id)
    .fetch_optional(&mut *tx)
    .await?;
    if taken.is_some() {
        return Err(AppError::Conflict("This ID is taken.".into()));
    }
    sqlx::query("INSERT INTO e2ee_libraries (id, user_id) VALUES (?, ?)")
        .bind(&id)
        .bind(user_id)
        .execute(&mut *tx)
        .await?;
    sqlx::query(
        "INSERT INTO e2ee_library_keys (library_id, epoch, ark_version, record) VALUES (?, 1, ?, ?)",
    )
    .bind(&id)
    .bind(account.ark_version)
    .bind(record.to_bytes().to_vec())
    .execute(&mut *tx)
    .await?;
    changes::record_target(&mut tx, CONTAINER, &id, "", changes::KEYS).await?;
    tx.commit().await?;
    changes::wake();
    tracing::info!(user_id, library_id = %id, "E2EE library created");
    let row = find(pool, &id)
        .await?
        .ok_or_else(|| AppError::Internal("E2EE library vanished".into()))?;
    out(pool, &row).await
}

/// The library's root keys wrapped again under a new ARK, for
/// "Secure my account" (§10.4): one record per epoch.
pub struct Rewrapped {
    library_id: String,
    records: BTreeMap<u32, Vec<u8>>,
}

/// Check that `records` wrap every epoch of the caller's library under
/// `new_ark`. `None` without a library (then `records` must be empty).
pub async fn check_rewraps(
    pool: &DbPool,
    user_id: &str,
    new_ark: u32,
    records: &[Vec<u8>],
) -> Result<Option<Rewrapped>, AppError> {
    let Some(library) = find_for_user(pool, user_id).await? else {
        if records.is_empty() {
            return Ok(None);
        }
        return Err(malformed("library_keys"));
    };
    let mut by_epoch = BTreeMap::new();
    for bytes in records {
        let r = ChainRecord::parse(bytes).map_err(|_| malformed("library_keys"))?;
        let r = root_record(
            "library_keys",
            bytes,
            &library.id,
            user_id,
            r.child_key_version,
            new_ark,
        )?;
        if by_epoch
            .insert(r.child_key_version, r.to_bytes().to_vec())
            .is_some()
        {
            return Err(malformed("library_keys"));
        }
    }
    Ok(Some(Rewrapped {
        library_id: library.id,
        records: by_epoch,
    }))
}

/// Inside the rotation's transaction: the epochs are still the ones that
/// were checked, and each is replaced by its new wrap.
pub async fn apply_rewraps(
    conn: &mut SqliteConnection,
    user_id: &str,
    new_ark: u32,
    rewrapped: Option<&Rewrapped>,
) -> Result<(), AppError> {
    let library = find_for_user(&mut *conn, user_id).await?;
    let (library, rewrapped) = match (library, rewrapped) {
        (None, None) => return Ok(()),
        (Some(l), Some(r)) if l.id == r.library_id => (l, r),
        // A library was created after the request was checked.
        _ => return Err(changed_meanwhile()),
    };
    let epochs: Vec<i64> =
        sqlx::query_scalar("SELECT epoch FROM e2ee_library_keys WHERE library_id = ?")
            .bind(&library.id)
            .fetch_all(&mut *conn)
            .await?;
    let wanted: Vec<i64> = rewrapped.records.keys().map(|&e| i64::from(e)).collect();
    let mut have = epochs;
    have.sort_unstable();
    if have != wanted {
        return Err(malformed("library_keys"));
    }
    for (epoch, record) in &rewrapped.records {
        sqlx::query(sqlx::AssertSqlSafe(format!(
            "UPDATE e2ee_library_keys SET record = ?, ark_version = ?, created_at = {NOW}
             WHERE library_id = ? AND epoch = ?"
        )))
        .bind(record)
        .bind(i64::from(new_ark))
        .bind(&library.id)
        .bind(i64::from(*epoch))
        .execute(&mut *conn)
        .await?;
    }
    changes::record_target(conn, CONTAINER, &library.id, "", changes::KEYS).await?;
    Ok(())
}
