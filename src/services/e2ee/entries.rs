//! Folders, renames, moves and the trash for E2EE entries (e2ee.md §6, §7.2,
//! §14; storage-safety §6).
//!
//! Every write to an existing entry needs `If-Match` with its etag (`428`
//! without, `412` on a mismatch). Moving to the trash sets `deleted_at` on
//! the entry; what's below it keeps its rows and comes back with it.
//! Deleting for good (explicitly, or when the trash retention ends) removes
//! the rows of the whole subtree in one transaction and releases every blob
//! nothing else references; garbage collection deletes them after its grace
//! period. A clock that's behind the newest trash time stops the purge.

use serde::Deserialize;
use sqlx::SqliteConnection;

use super::commit::{check_keys, require_if_match};
use super::library::CONTAINER;
use super::tree::{self, Container, NameIn};
use super::uploads::{self, UploadRow};
use super::views::{self, EntryOut};
use super::{b64, malformed, parse_id};
use crate::db::DbPool;
use crate::errors::{AppError, PreconditionDetails};
use crate::services::blobs::gc;
use crate::services::changes;
use crate::services::conditions::Precondition;

#[derive(Debug, Clone, Deserialize)]
pub struct FolderIn {
    pub id: String,
    #[serde(flatten)]
    pub name: NameIn,
    /// Key version 1 of the folder key, under the parent's key.
    #[serde(with = "b64")]
    pub key: Vec<u8>,
}

#[derive(Debug, Clone, Deserialize)]
pub struct MoveIn {
    /// The new folder; the current one if absent.
    #[serde(default)]
    pub parent_id: Option<String>,
    /// The name, encrypted again (under the new folder's key for a move).
    #[serde(flatten)]
    pub name: NameIn,
    /// For a move: the next key version, under the new folder's key.
    #[serde(default, with = "b64::opt")]
    pub key: Option<Vec<u8>>,
}

#[derive(Debug, Clone, Default, Deserialize)]
pub struct RestoreIn {
    /// A new name, when the old one is taken (`409 name_taken`).
    #[serde(flatten)]
    pub name: Option<NameIn>,
}

#[derive(Debug, Clone, Deserialize)]
pub struct KeysIn {
    /// New key versions, top-down.
    pub keys: Vec<String>,
}

fn precondition_failed(e: &tree::EntryRow) -> AppError {
    AppError::PreconditionFailed(Box::new(PreconditionDetails {
        current_etag: Some(e.etag()),
        current_id: Some(e.id.clone()),
        conflict_copy: None,
    }))
}

fn new_entry_id(text: &str) -> Result<String, AppError> {
    let id = parse_id("id", text)?;
    if id.is_nil() {
        return Err(malformed("id"));
    }
    Ok(id.to_hyphenated())
}

async fn id_free(conn: &mut SqliteConnection, id: &str) -> Result<bool, AppError> {
    let taken: Option<i64> = sqlx::query_scalar(
        "SELECT 1 FROM e2ee_entries WHERE id = ?1 UNION ALL SELECT 1 FROM e2ee_libraries WHERE id = ?1",
    )
    .bind(id)
    .fetch_optional(&mut *conn)
    .await?;
    Ok(taken.is_none())
}

async fn finish(
    mut tx: sqlx::Transaction<'_, sqlx::Sqlite>,
    id: &str,
) -> Result<EntryOut, AppError> {
    let row = tree::entry(&mut *tx, id)
        .await?
        .ok_or_else(|| AppError::Internal("E2EE entry vanished".into()))?;
    let out = views::entry_out(&mut tx, row).await?;
    tx.commit().await?;
    changes::wake();
    Ok(out)
}

/// Make a folder in `parent`.
pub async fn create_folder(
    pool: &DbPool,
    user_id: &str,
    container: &Container,
    parent: &str,
    req: &FolderIn,
) -> Result<EntryOut, AppError> {
    let id = new_entry_id(&req.id)?;
    let key = tree::parse_record("key", &req.key)?;
    let mut tx = pool.begin().await?;
    tree::check_live_folder(&mut tx, container, parent).await?;
    if parent != container.id
        && tree::ancestors(&mut tx, container, parent).await?.len() >= tree::MAX_DEPTH
    {
        return Err(AppError::Validation("Folders nest too deep here.".into()));
    }
    req.name.check(&mut tx, container, parent).await?;
    tree::check_new_key(&mut tx, container, &key, &id, 1, parent, &[]).await?;
    if !id_free(&mut tx, &id).await? {
        return Err(AppError::Conflict("This ID is taken.".into()));
    }
    if let Some(other) = tree::name_taken(&mut tx, parent, &req.name.name_mac, None).await? {
        return Err(tree::name_taken_error(&other));
    }
    sqlx::query(
        "INSERT INTO e2ee_entries (id, container_type, container_id, parent_id, kind, enc_name,
             name_key_version, name_mac, created_by)
         VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)",
    )
    .bind(&id)
    .bind(CONTAINER)
    .bind(&container.id)
    .bind(parent)
    .bind(tree::FOLDER)
    .bind(&req.name.enc_name)
    .bind(i64::from(req.name.name_key_version))
    .bind(&req.name.name_mac)
    .bind(user_id)
    .execute(&mut *tx)
    .await?;
    tree::insert_key(&mut tx, container, &key).await?;
    tree::touch(&mut tx, container, &id).await?;
    changes::record_target(&mut tx, CONTAINER, &container.id, &id, changes::CHANGED).await?;
    finish(tx, &id).await
}

/// How many folder levels lie below `id` (0 for a file or an empty folder).
async fn depth_below(conn: &mut SqliteConnection, id: &str) -> Result<usize, AppError> {
    let depth: i64 = sqlx::query_scalar(
        "WITH RECURSIVE down(id, depth) AS (
             SELECT ?, 0
             UNION ALL
             SELECT e.id, down.depth + 1 FROM e2ee_entries e JOIN down ON e.parent_id = down.id
             WHERE down.depth < 70
         )
         SELECT MAX(depth) FROM down",
    )
    .bind(id)
    .fetch_one(&mut *conn)
    .await?;
    Ok(usize::try_from(depth).unwrap_or(0))
}

/// Rename or move an entry.
pub async fn move_entry(
    pool: &DbPool,
    container: &Container,
    id: &str,
    precondition: &Precondition,
    req: &MoveIn,
) -> Result<EntryOut, AppError> {
    require_if_match(precondition)?;
    let mut tx = pool.begin().await?;
    let e = tree::entry_in(&mut tx, container, id).await?;
    if e.deleted_at.is_some() {
        return Err(tree::in_trash());
    }
    if !precondition.allows(Some(e.etag().as_str())) {
        return Err(precondition_failed(&e));
    }
    let parent = match &req.parent_id {
        Some(p) => parse_id("parent_id", p)?.to_hyphenated(),
        None => e.parent_id.clone(),
    };
    tree::check_live_folder(&mut tx, container, &parent).await?;
    let moved = parent != e.parent_id;
    let key = match (&req.key, moved) {
        (Some(bytes), true) => {
            let record = tree::parse_record("key", bytes)?;
            let next = tree::latest_key_version(&mut tx, id).await? + 1;
            tree::check_new_key(&mut tx, container, &record, id, next, &parent, &[]).await?;
            Some(record)
        }
        (None, false) => None,
        _ => return Err(malformed("key")),
    };
    if moved && e.is_folder() {
        let above = if parent == container.id {
            Vec::new()
        } else {
            tree::ancestors(&mut tx, container, &parent).await?
        };
        if above.iter().any(|a| a == id) {
            return Err(AppError::Validation(
                "A folder can't go inside itself.".into(),
            ));
        }
        if above.len() + depth_below(&mut tx, id).await? >= tree::MAX_DEPTH {
            return Err(AppError::Validation("Folders would nest too deep.".into()));
        }
    }
    req.name.check(&mut tx, container, &parent).await?;
    if let Some(other) = tree::name_taken(&mut tx, &parent, &req.name.name_mac, Some(id)).await? {
        return Err(tree::name_taken_error(&other));
    }
    if let Some(record) = &key {
        tree::insert_key(&mut tx, container, record).await?;
    }
    // Changes the folder it leaves, too.
    tree::touch(&mut tx, container, &e.parent_id).await?;
    sqlx::query(
        "UPDATE e2ee_entries SET parent_id = ?, enc_name = ?, name_key_version = ?, name_mac = ?
         WHERE id = ?",
    )
    .bind(&parent)
    .bind(&req.name.enc_name)
    .bind(i64::from(req.name.name_key_version))
    .bind(&req.name.name_mac)
    .bind(id)
    .execute(&mut *tx)
    .await?;
    tree::touch(&mut tx, container, id).await?;
    changes::record_target(&mut tx, CONTAINER, &container.id, id, changes::CHANGED).await?;
    finish(tx, id).await
}

/// Add key versions on the way to `id` (e.g. after its folder moved).
pub async fn add_keys(
    pool: &DbPool,
    container: &Container,
    id: &str,
    req: &KeysIn,
) -> Result<EntryOut, AppError> {
    if req.keys.is_empty() || req.keys.len() > tree::MAX_DEPTH + 1 {
        return Err(malformed("keys"));
    }
    let mut tx = pool.begin().await?;
    tree::entry_in(&mut tx, container, id).await?;
    let keys = check_keys(&mut tx, container, &req.keys).await?;
    for k in &keys {
        tree::insert_key(&mut tx, container, k).await?;
        let node = k.child_id.to_hyphenated();
        changes::record_target(&mut tx, CONTAINER, &container.id, &node, changes::CHANGED).await?;
    }
    tree::touch(&mut tx, container, id).await?;
    finish(tx, id).await
}

/// Move an entry to the trash.
pub async fn trash(
    pool: &DbPool,
    user_id: &str,
    container: &Container,
    id: &str,
    precondition: &Precondition,
) -> Result<(), AppError> {
    require_if_match(precondition)?;
    let mut tx = pool.begin().await?;
    let e = tree::entry_in(&mut tx, container, id).await?;
    if e.deleted_at.is_some() {
        return Err(tree::in_trash());
    }
    if !precondition.allows(Some(e.etag().as_str())) {
        return Err(precondition_failed(&e));
    }
    sqlx::query(
        "UPDATE e2ee_entries SET deleted_at = strftime('%Y-%m-%dT%H:%M:%SZ', 'now'), deleted_by = ?
         WHERE id = ? AND deleted_at IS NULL",
    )
    .bind(user_id)
    .bind(id)
    .execute(&mut *tx)
    .await?;
    tree::touch(&mut tx, container, id).await?;
    changes::record_target(&mut tx, CONTAINER, &container.id, id, changes::DELETED).await?;
    tx.commit().await?;
    changes::wake();
    Ok(())
}

/// Bring an entry back from the trash, optionally under a new name.
pub async fn restore(
    pool: &DbPool,
    container: &Container,
    id: &str,
    req: &RestoreIn,
) -> Result<EntryOut, AppError> {
    let mut tx = pool.begin().await?;
    let e = tree::entry_in(&mut tx, container, id).await?;
    if e.deleted_at.is_none() {
        return Err(AppError::Conflict("This isn't in the trash.".into()));
    }
    tree::check_live_folder(&mut tx, container, &e.parent_id).await?;
    let mac = match &req.name {
        Some(name) => {
            name.check(&mut tx, container, &e.parent_id).await?;
            name.name_mac.clone()
        }
        None => e.name_mac.clone(),
    };
    if let Some(other) = tree::name_taken(&mut tx, &e.parent_id, &mac, Some(id)).await? {
        return Err(tree::name_taken_error(&other));
    }
    if let Some(name) = &req.name {
        sqlx::query(
            "UPDATE e2ee_entries SET enc_name = ?, name_key_version = ?, name_mac = ? WHERE id = ?",
        )
        .bind(&name.enc_name)
        .bind(i64::from(name.name_key_version))
        .bind(&name.name_mac)
        .bind(id)
        .execute(&mut *tx)
        .await?;
    }
    sqlx::query("UPDATE e2ee_entries SET deleted_at = NULL, deleted_by = NULL WHERE id = ?")
        .bind(id)
        .execute(&mut *tx)
        .await?;
    tree::touch(&mut tx, container, id).await?;
    // The entry and everything below it that isn't in the trash on its own
    // shows up again in the change feed.
    sqlx::query(
        "WITH RECURSIVE down(id, depth) AS (
             SELECT ?1, 0
             UNION ALL
             SELECT e.id, down.depth + 1 FROM e2ee_entries e JOIN down ON e.parent_id = down.id
             WHERE e.deleted_at IS NULL AND down.depth < 70
         )
         INSERT INTO changes (target_type, target_id, entry_id, kind, token)
         SELECT ?2, ?3, id, ?4, lower(hex(randomblob(8))) FROM down",
    )
    .bind(id)
    .bind(CONTAINER)
    .bind(&container.id)
    .bind(changes::CHANGED)
    .execute(&mut *tx)
    .await?;
    finish(tx, id).await
}

/// Entries in the trash (the ones moved there, not what's inside them).
pub async fn trash_list(pool: &DbPool, container: &Container) -> Result<Vec<EntryOut>, AppError> {
    let mut conn = pool.acquire().await?;
    let rows = sqlx::query_as::<_, tree::EntryRow>(sqlx::AssertSqlSafe(format!(
        "SELECT {} FROM e2ee_entries
         WHERE container_type = ? AND container_id = ? AND deleted_at IS NOT NULL
         ORDER BY deleted_at DESC, id",
        tree::ENTRY_COLUMNS
    )))
    .bind(CONTAINER)
    .bind(&container.id)
    .fetch_all(&mut *conn)
    .await?;
    let mut out = Vec::with_capacity(rows.len());
    for row in rows {
        out.push(views::entry_out(&mut conn, row).await?);
    }
    Ok(out)
}

/// Remove `id` and everything below it: versions, key versions, entries,
/// and open uploads into them. Blobs nothing else uses are released.
/// Returns how many entries went.
pub async fn purge_in(
    conn: &mut SqliteConnection,
    container: &Container,
    id: &str,
    reason: &str,
) -> Result<u64, AppError> {
    let ids: Vec<String> = sqlx::query_scalar(
        "WITH RECURSIVE down(id, depth) AS (
             SELECT ?1, 0
             UNION ALL
             SELECT e.id, down.depth + 1 FROM e2ee_entries e JOIN down ON e.parent_id = down.id
             WHERE e.container_id = ?2 AND down.depth < 70
         )
         SELECT id FROM down",
    )
    .bind(id)
    .bind(&container.id)
    .fetch_all(&mut *conn)
    .await?;
    let list = serde_json::to_string(&ids)
        .map_err(|e| AppError::Internal(format!("Failed to encode IDs: {e}")))?;
    let blobs: Vec<String> = sqlx::query_scalar(
        "SELECT DISTINCT blob_id FROM e2ee_versions
         WHERE entry_id IN (SELECT value FROM json_each(?))",
    )
    .bind(&list)
    .fetch_all(&mut *conn)
    .await?;
    let sessions: Vec<UploadRow> = sqlx::query_as::<_, UploadRow>(
        "SELECT id, user_id, container_id, entry_id, version_id, size, chunk_size, state, blob_id,
                expires_at
         FROM e2ee_uploads
         WHERE state IN ('uploading', 'assembled')
           AND entry_id IN (SELECT value FROM json_each(?))",
    )
    .bind(&list)
    .fetch_all(&mut *conn)
    .await?;
    for s in &sessions {
        uploads::release_in(conn, s, reason).await?;
    }
    for table in [
        "DELETE FROM e2ee_versions WHERE entry_id IN (SELECT value FROM json_each(?))",
        "DELETE FROM e2ee_node_keys WHERE node_id IN (SELECT value FROM json_each(?))",
        "DELETE FROM e2ee_entries WHERE id IN (SELECT value FROM json_each(?))",
    ] {
        sqlx::query(table).bind(&list).execute(&mut *conn).await?;
    }
    for blob in &blobs {
        gc::release_in(conn, blob, reason).await?;
    }
    Ok(ids.len() as u64)
}

/// Delete an entry for good. A live entry needs `If-Match`; one in the
/// trash doesn't.
pub async fn delete_forever(
    pool: &DbPool,
    container: &Container,
    id: &str,
    precondition: &Precondition,
) -> Result<u64, AppError> {
    let mut tx = pool.begin().await?;
    let e = tree::entry_in(&mut tx, container, id).await?;
    if e.deleted_at.is_none() {
        require_if_match(precondition)?;
        if !precondition.allows(Some(e.etag().as_str())) {
            return Err(precondition_failed(&e));
        }
    }
    let n = purge_in(&mut tx, container, id, "deleted").await?;
    tree::touch(&mut tx, container, &e.parent_id).await?;
    changes::record_target(&mut tx, CONTAINER, &container.id, id, changes::DELETED).await?;
    tx.commit().await?;
    changes::wake();
    Ok(n)
}

/// Purge `id` if it's still in the trash, and with `before`, was put there
/// no later than that time. What to purge is listed before each
/// transaction, so this checks again: an entry restored (or trashed again)
/// meanwhile stays. The check is a write, so it takes the write lock and
/// nothing can restore the entry between it and the purge.
pub async fn purge_if_trashed(
    conn: &mut SqliteConnection,
    container: &Container,
    id: &str,
    before: Option<&str>,
    reason: &str,
) -> Result<u64, AppError> {
    let still = sqlx::query(
        "UPDATE e2ee_entries SET deleted_at = deleted_at
         WHERE id = ?1 AND container_type = ?2 AND container_id = ?3 AND deleted_at IS NOT NULL
           AND (?4 IS NULL OR deleted_at <= ?4)",
    )
    .bind(id)
    .bind(CONTAINER)
    .bind(&container.id)
    .bind(before)
    .execute(&mut *conn)
    .await?;
    if still.rows_affected() != 1 {
        return Ok(0);
    }
    purge_in(conn, container, id, reason).await
}

/// Empty the trash. Returns how many entries went.
pub async fn empty_trash(pool: &DbPool, container: &Container) -> Result<u64, AppError> {
    let ids: Vec<String> = sqlx::query_scalar(
        "SELECT id FROM e2ee_entries
         WHERE container_type = ? AND container_id = ? AND deleted_at IS NOT NULL",
    )
    .bind(CONTAINER)
    .bind(&container.id)
    .fetch_all(pool)
    .await?;
    let mut total = 0;
    for id in ids {
        let mut tx = pool.begin().await?;
        // Gone already if it was inside another trashed folder; kept if it
        // was restored meanwhile.
        total += purge_if_trashed(&mut tx, container, &id, None, "trash_emptied").await?;
        tx.commit().await?;
    }
    Ok(total)
}

/// Purge entries in the trash for longer than `retention_days`, in every
/// E2EE library. Returns how many entries went.
pub async fn purge_expired(pool: &DbPool, retention_days: u64) -> Result<u64, AppError> {
    let ahead: i64 = sqlx::query_scalar(
        "SELECT COUNT(*) FROM e2ee_entries
         WHERE deleted_at > strftime('%Y-%m-%dT%H:%M:%SZ', 'now', '+1 hour')",
    )
    .fetch_one(pool)
    .await?;
    if ahead > 0 {
        tracing::error!(
            entries = ahead,
            "E2EE trash: items were deleted in the future; the clock looks wrong, nothing is purged"
        );
        return Ok(0);
    }
    let cutoff: String = sqlx::query_scalar("SELECT strftime('%Y-%m-%dT%H:%M:%SZ', 'now', ?)")
        .bind(format!("-{retention_days} days"))
        .fetch_one(pool)
        .await?;
    let due: Vec<(String, String)> = sqlx::query_as(
        "SELECT e.id, e.container_id FROM e2ee_entries e
         WHERE e.container_type = 'e2ee_library' AND e.deleted_at IS NOT NULL
           AND e.deleted_at <= ?",
    )
    .bind(&cutoff)
    .fetch_all(pool)
    .await?;
    let mut total = 0;
    for (id, library_id) in due {
        let Some(lib) = super::library::find(pool, &library_id).await? else {
            continue;
        };
        let container = Container::library(&lib);
        let mut tx = pool.begin().await?;
        let n = purge_if_trashed(
            &mut tx,
            &container,
            &id,
            Some(cutoff.as_str()),
            "trash_expired",
        )
        .await?;
        if n == 0 {
            continue;
        }
        total += n;
        changes::record_target(&mut tx, CONTAINER, &container.id, &id, changes::DELETED).await?;
        tx.commit().await?;
    }
    if total > 0 {
        changes::wake();
    }
    Ok(total)
}
