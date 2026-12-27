//! Reading the change feed (#98): what changed in a user's library and
//! spaces since a cursor.
//!
//! Each changed entry is reported once per page, as it is now, with the same
//! fields as a listing (ID, parent ID, name, path, size, modification time,
//! etag, content hash). Entries that are gone are `deleted`; a deleted folder
//! takes everything below it. Spaces the user gained or lost access to are
//! `space_added` / `space_removed`; after `space_added` a client lists the
//! space. In a space whose key this user hasn't opened, items say only that
//! the entry changed (`locked`), without names.
//!
//! See `changes` for how the log and cursors work.

use std::time::Duration;

use serde::Serialize;

use crate::config::AppConfig;
use crate::db::DbPool;
use crate::errors::AppError;
use crate::models::library::PersonalLibrary;
use crate::models::space::{Space, SpaceWithMeta};
use crate::services::changes::{self, Cursor, Row};
use crate::services::fs_service::{self, FsEntry, TargetKind};
use crate::services::key_service::{self, SpaceLockState};
use crate::services::unlock_state::UnlockState;
use crate::services::{e2ee, entry_ids, fingerprints};

pub const DEFAULT_LIMIT: i64 = 500;
pub const MAX_LIMIT: i64 = 1000;
/// Longest a request waits for a change (`wait`), under common proxy
/// timeouts.
pub const MAX_WAIT_SECS: u64 = 30;

#[derive(Debug, Serialize)]
pub struct FeedPage {
    /// Pass this as `cursor` next time.
    pub cursor: String,
    /// More changes are waiting: ask again right away.
    pub has_more: bool,
    pub items: Vec<FeedItem>,
}

#[derive(Debug, Serialize)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum FeedItem {
    Entry {
        target_type: &'static str,
        target_id: String,
        id: String,
        deleted: bool,
        #[serde(skip_serializing_if = "std::ops::Not::not")]
        locked: bool,
        #[serde(skip_serializing_if = "Option::is_none")]
        entry: Option<FeedEntry>,
    },
    SpaceAdded {
        space_id: String,
        name: String,
    },
    SpaceRemoved {
        space_id: String,
    },
    /// E2EE key material changed (`scope`: `account` or `library`): refresh
    /// the key cache (e2ee.md §7.4).
    Keys {
        scope: &'static str,
        target_id: String,
    },
}

/// The entry of a feed item: as in a listing, or an E2EE entry (encrypted
/// name, no path).
#[derive(Debug, Serialize)]
#[serde(untagged)]
pub enum FeedEntry {
    Plain(Box<FsEntry>),
    E2ee(Box<crate::services::e2ee::views::EntryOut>),
}

impl FeedItem {
    fn gone(kind: TargetKind, target_id: &str, id: &str) -> Self {
        FeedItem::Entry {
            target_type: kind.as_str(),
            target_id: target_id.to_string(),
            id: id.to_string(),
            deleted: true,
            locked: false,
            entry: None,
        }
    }
}

/// What the request asked for.
pub struct FeedRequest<'a> {
    pub cursor: Option<&'a str>,
    pub limit: Option<i64>,
    pub wait_secs: Option<u64>,
}

/// One page of changes for `user_id`. Without a cursor, the current cursor
/// and no items (list everything after taking it). With `wait_secs`, a
/// request that finds nothing waits up to that long for a change.
pub async fn read(
    pool: &DbPool,
    config: &AppConfig,
    unlock: &UnlockState,
    user_id: &str,
    req: FeedRequest<'_>,
) -> Result<FeedPage, AppError> {
    let library = PersonalLibrary::find_by_user(pool, user_id)
        .await?
        .ok_or(AppError::NotFound)?;
    let limit = req.limit.unwrap_or(DEFAULT_LIMIT).clamp(1, MAX_LIMIT);

    let Some(cursor) = req.cursor else {
        // Record space changes first, so they sit behind the new cursor.
        visible_spaces(pool, user_id).await?;
        return Ok(FeedPage {
            cursor: changes::head(pool).await?.encode(),
            has_more: false,
            items: Vec::new(),
        });
    };
    let cursor = Cursor::parse(cursor)?;
    changes::check(pool, &cursor).await?;

    let wait = Duration::from_secs(req.wait_secs.unwrap_or(0).min(MAX_WAIT_SECS));
    let deadline = tokio::time::Instant::now() + wait;
    loop {
        let mut notified = std::pin::pin!(changes::next_change());
        let _ = notified.as_mut().enable();
        let page = read_once(pool, config, unlock, user_id, &library.id, &cursor, limit).await?;
        if !page.items.is_empty() || tokio::time::Instant::now() >= deadline {
            return Ok(page);
        }
        let _ = tokio::time::timeout_at(deadline, notified).await;
    }
}

/// Spaces the user can see now, after recording any that came or went.
async fn visible_spaces(pool: &DbPool, user_id: &str) -> Result<Vec<SpaceWithMeta>, AppError> {
    let spaces = Space::find_all_for_user(pool, user_id).await?;
    let ids: Vec<String> = spaces.iter().map(|s| s.space.id.clone()).collect();
    changes::sync_spaces(pool, user_id, &ids).await?;
    Ok(spaces)
}

async fn read_once(
    pool: &DbPool,
    config: &AppConfig,
    unlock: &UnlockState,
    user_id: &str,
    library_id: &str,
    cursor: &Cursor,
    limit: i64,
) -> Result<FeedPage, AppError> {
    let spaces = visible_spaces(pool, user_id).await?;
    let ids: Vec<String> = spaces.iter().map(|s| s.space.id.clone()).collect();
    // Everything up to `head` is looked at; later rows wait for the next read.
    let head = changes::head(pool).await?;
    let e2ee_library = e2ee::library::find_for_user(pool, user_id).await?;
    let mut rows = changes::rows(
        pool,
        user_id,
        library_id,
        &ids,
        e2ee_library.as_ref().map(|l| l.id.as_str()),
        cursor.seq,
        head.seq,
        limit + 1,
    )
    .await?;
    let has_more = rows.len() as i64 > limit;
    rows.truncate(limit as usize);
    let next = match (has_more, rows.last()) {
        (true, Some(last)) => Cursor {
            seq: last.seq,
            token: last.token.clone(),
        },
        _ => head,
    };

    let mut open: Vec<(String, bool)> = Vec::new();
    let mut items = Vec::with_capacity(rows.len());
    for row in &rows {
        if row.target_type == "user" {
            items.push(space_item(row, &spaces));
            continue;
        }
        if let Some(item) = e2ee::feed::item(pool, row, e2ee_library.as_ref()).await? {
            items.push(item);
            continue;
        }
        let Some(kind) = TargetKind::parse(&row.target_type) else {
            continue;
        };
        let readable = match kind {
            TargetKind::Library => true,
            TargetKind::Space => match open.iter().find(|(id, _)| *id == row.target_id) {
                Some((_, o)) => *o,
                None => {
                    let o = space_open(pool, unlock, user_id, &spaces, &row.target_id).await?;
                    open.push((row.target_id.clone(), o));
                    o
                }
            },
        };
        entry_items(pool, config, unlock, kind, row, readable, &mut items).await?;
    }
    Ok(FeedPage {
        cursor: next.encode(),
        has_more,
        items,
    })
}

fn space_item(row: &Row, spaces: &[SpaceWithMeta]) -> FeedItem {
    let space = spaces.iter().find(|s| s.space.id == row.entry_id);
    match (row.kind.as_str(), space) {
        (changes::SPACE_ADDED, Some(s)) => FeedItem::SpaceAdded {
            space_id: s.space.id.clone(),
            name: s.space.name.clone(),
        },
        _ => FeedItem::SpaceRemoved {
            space_id: row.entry_id.clone(),
        },
    }
}

/// Whether this user can read files in the space right now (the same check
/// as the file routes).
async fn space_open(
    pool: &DbPool,
    unlock: &UnlockState,
    user_id: &str,
    spaces: &[SpaceWithMeta],
    space_id: &str,
) -> Result<bool, AppError> {
    let Some(space) = spaces.iter().find(|s| s.space.id == space_id) else {
        return Ok(false);
    };
    if space.space.encryption_mode == key_service::SPACE_SERVER {
        return Ok(true);
    }
    Ok(
        key_service::space_access_state(pool, unlock, &space.space, user_id).await?
            == SpaceLockState::Open,
    )
}

/// The item (or items) for one changed entry.
async fn entry_items(
    pool: &DbPool,
    config: &AppConfig,
    unlock: &UnlockState,
    kind: TargetKind,
    row: &Row,
    readable: bool,
    items: &mut Vec<FeedItem>,
) -> Result<(), AppError> {
    let target_id = row.target_id.as_str();
    let (path, _) = match entry_ids::resolve(pool, kind, target_id, &row.entry_id).await {
        Ok(found) => found,
        Err(AppError::NotFound) => {
            items.push(FeedItem::gone(kind, target_id, &row.entry_id));
            return Ok(());
        }
        Err(e) => return Err(e),
    };
    if !readable {
        items.push(FeedItem::Entry {
            target_type: kind.as_str(),
            target_id: target_id.to_string(),
            id: row.entry_id.clone(),
            deleted: false,
            locked: true,
            entry: None,
        });
        return Ok(());
    }
    let info = match kind {
        TargetKind::Library => {
            fs_service::get_entry_info(config, unlock, target_id, &path, false).await
        }
        TargetKind::Space => {
            fs_service::get_space_entry_info(config, unlock, target_id, &path, false).await
        }
    };
    let mut entry = match info {
        Ok(entry) => entry,
        // Recorded but no longer on disk (removed outside IronDrive).
        Err(AppError::NotFound) => {
            items.push(FeedItem::gone(kind, target_id, &row.entry_id));
            return Ok(());
        }
        Err(e) => return Err(e),
    };
    fingerprints::describe(
        pool,
        config,
        kind,
        target_id,
        std::slice::from_mut(&mut entry),
    )
    .await?;
    let Some(id) = entry.id.clone() else {
        return Ok(());
    };
    // A file replaced by a folder of the same name (or the reverse) outside
    // IronDrive gets a new ID: the old one is gone.
    if id != row.entry_id {
        items.push(FeedItem::gone(kind, target_id, &row.entry_id));
    }
    items.push(FeedItem::Entry {
        target_type: kind.as_str(),
        target_id: target_id.to_string(),
        id,
        deleted: false,
        locked: false,
        entry: Some(FeedEntry::Plain(Box::new(entry))),
    });
    Ok(())
}
