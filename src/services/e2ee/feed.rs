//! E2EE items in the change feed (e2ee.md §7.4): entries with their
//! encrypted names and key versions, never plaintext, and `keys` items when
//! an account's or a library's key material changed.

use super::keyring::ACCOUNT_TARGET;
use super::library::{LibraryRow, CONTAINER};
use super::tree::{self, Container};
use super::views;
use crate::db::DbPool;
use crate::errors::AppError;
use crate::services::change_feed::{FeedEntry, FeedItem};
use crate::services::changes::{self, Row};

fn gone(library_id: &str, id: &str) -> FeedItem {
    FeedItem::Entry {
        target_type: CONTAINER,
        target_id: library_id.to_string(),
        id: id.to_string(),
        deleted: true,
        locked: false,
        entry: None,
    }
}

/// The item for an E2EE row, `None` for rows of other targets.
pub async fn item(
    pool: &DbPool,
    row: &Row,
    library: Option<&LibraryRow>,
) -> Result<Option<FeedItem>, AppError> {
    match row.target_type.as_str() {
        ACCOUNT_TARGET => Ok(Some(FeedItem::Keys {
            scope: "account",
            target_id: row.target_id.clone(),
        })),
        CONTAINER => {
            let Some(lib) = library.filter(|l| l.id == row.target_id) else {
                return Ok(None);
            };
            if row.kind == changes::KEYS {
                return Ok(Some(FeedItem::Keys {
                    scope: "library",
                    target_id: lib.id.clone(),
                }));
            }
            let container = Container::library(lib);
            let mut conn = pool.acquire().await?;
            let Some(entry) = tree::entry(&mut *conn, &row.entry_id)
                .await?
                .filter(|e| e.container_id == lib.id)
            else {
                return Ok(Some(gone(&lib.id, &row.entry_id)));
            };
            // In the trash itself, or below something that is.
            let live = entry.deleted_at.is_none()
                && tree::check_live_folder(&mut conn, &container, &entry.parent_id)
                    .await
                    .is_ok();
            if !live {
                return Ok(Some(gone(&lib.id, &row.entry_id)));
            }
            let out = views::entry_out(&mut conn, entry).await?;
            Ok(Some(FeedItem::Entry {
                target_type: CONTAINER,
                target_id: lib.id.clone(),
                id: out.id.clone(),
                deleted: false,
                locked: false,
                entry: Some(FeedEntry::E2ee(Box::new(out))),
            }))
        }
        _ => Ok(None),
    }
}
