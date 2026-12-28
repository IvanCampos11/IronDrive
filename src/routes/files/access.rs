//! Find the entry behind an ID and check that the caller may use it.
//!
//! An ID can belong to the caller's library or to any space they are a
//! member of; the ID of the library or of a space addresses its root. IDs the
//! caller can't see are `NotFound`, whatever the reason.

use crate::db::DbPool;
use crate::errors::AppError;
use crate::guards::space_guard::{self, SpaceNeed};
use crate::models::library::PersonalLibrary;
use crate::services::fs_service::TargetKind;
use crate::services::unlock_state::UnlockState;

/// An entry the caller may use, with where it lives.
#[derive(Debug, Clone)]
pub struct Located {
    pub kind: TargetKind,
    /// Library or space ID.
    pub target_id: String,
    /// Path inside the library or space (`""` for its root).
    pub path: String,
    pub is_dir: bool,
    /// The caller's permission in the space; `None` in their own library.
    pub space_permission: Option<String>,
}

impl Located {
    pub fn is_root(&self) -> bool {
        self.path.is_empty()
    }

    /// Skipping the trash removes data for everyone in a space, so only
    /// space admins may (same rule as the path-based space routes).
    pub fn may_delete_permanently(&self) -> bool {
        matches!(self.space_permission.as_deref(), None | Some("admin"))
    }

    pub fn same_target(&self, other: &Located) -> bool {
        self.kind == other.kind && self.target_id == other.target_id
    }

    /// Path of a child called `name` (already checked with [`valid_name`]).
    pub fn child_path(&self, name: &str) -> String {
        if self.path.is_empty() {
            name.to_string()
        } else {
            format!("{}/{name}", self.path)
        }
    }

    /// Name of the entry itself (its last path segment).
    pub fn name(&self) -> &str {
        self.path
            .rsplit_once('/')
            .map_or(self.path.as_str(), |(_, last)| last)
    }
}

/// Look up `id` for `user_id`. `need` is checked in spaces; in the caller's
/// own library they may do everything.
pub async fn locate(
    pool: &DbPool,
    unlock: &UnlockState,
    user_id: &str,
    id: &str,
    need: SpaceNeed,
) -> Result<Located, AppError> {
    let library = PersonalLibrary::find_by_user(pool, user_id).await?;
    let library_id = library.map(|l| l.id);
    if library_id.as_deref() == Some(id) {
        return Ok(Located {
            kind: TargetKind::Library,
            target_id: id.to_string(),
            path: String::new(),
            is_dir: true,
            space_permission: None,
        });
    }

    let row: Option<(String, String, String, bool)> =
        sqlx::query_as("SELECT target_type, target_id, path, is_dir FROM entry_ids WHERE id = ?")
            .bind(id)
            .fetch_optional(pool)
            .await?;
    // No entry row: it may be the caller's end-to-end encrypted library or
    // one of its entries, which these routes can't serve (they need names
    // and server-side keys), or the ID of a space (its root).
    if row.is_none() && is_own_e2ee(pool, user_id, id).await? {
        return Err(e2ee_space());
    }
    let (kind, target_id, path, is_dir) = match row {
        Some((t, target, path, is_dir)) => (
            TargetKind::parse(&t).ok_or(AppError::NotFound)?,
            target,
            path,
            is_dir,
        ),
        None => (TargetKind::Space, id.to_string(), String::new(), true),
    };

    let space_permission = match kind {
        TargetKind::Library => {
            if library_id.as_deref() != Some(target_id.as_str()) {
                return Err(AppError::NotFound);
            }
            None
        }
        TargetKind::Space => {
            let space =
                space_guard::space_for_user(pool, unlock, user_id, &target_id, need).await?;
            Some(space.user_permission)
        }
    };
    Ok(Located {
        kind,
        target_id,
        path,
        is_dir,
        space_permission,
    })
}

/// `409 e2ee_space`: the ID is in an end-to-end encrypted library or space,
/// which only the E2EE ID routes (`/api/v1/e2ee/…`) serve (e2ee.md §7).
pub fn e2ee_space() -> AppError {
    AppError::Coded {
        status: rocket::http::Status::Conflict,
        code: "e2ee_space",
        message: "This is end-to-end encrypted. Open it with the IronDrive app.".into(),
    }
}

/// Whether `id` is the caller's E2EE library or an entry in it. Other
/// people's stay `404`.
async fn is_own_e2ee(pool: &DbPool, user_id: &str, id: &str) -> Result<bool, AppError> {
    let found: Option<i64> = sqlx::query_scalar(
        "SELECT 1 FROM e2ee_libraries WHERE user_id = ?1 AND id = ?2
         UNION ALL
         SELECT 1 FROM e2ee_entries e JOIN e2ee_libraries l ON l.id = e.container_id
         WHERE e.container_type = 'e2ee_library' AND l.user_id = ?1 AND e.id = ?2",
    )
    .bind(user_id)
    .bind(id)
    .fetch_optional(pool)
    .await?;
    Ok(found.is_some())
}

/// Like [`locate`], but the entry must be a folder (`validation` otherwise).
pub async fn locate_folder(
    pool: &DbPool,
    unlock: &UnlockState,
    user_id: &str,
    id: &str,
    need: SpaceNeed,
) -> Result<Located, AppError> {
    let folder = locate(pool, unlock, user_id, id, need).await?;
    if !folder.is_dir {
        return Err(AppError::Validation("Destination is not a folder.".into()));
    }
    Ok(folder)
}

/// A single file or folder name: not empty, no slashes, not `.` or `..`.
pub fn valid_name(name: &str) -> Result<String, AppError> {
    let n = name.trim();
    if n.is_empty() || n == "." || n == ".." || n.contains('/') || n.contains('\\') {
        return Err(AppError::Validation("Invalid name.".into()));
    }
    Ok(n.to_string())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn at(path: &str) -> Located {
        Located {
            kind: TargetKind::Library,
            target_id: "lib".into(),
            path: path.into(),
            is_dir: true,
            space_permission: None,
        }
    }

    #[test]
    fn names() {
        assert_eq!(valid_name(" a.txt ").unwrap(), "a.txt");
        for bad in ["", " ", ".", "..", "a/b", "a\\b"] {
            assert!(valid_name(bad).is_err(), "{bad:?}");
        }
    }

    #[test]
    fn child_paths() {
        assert_eq!(at("").child_path("x"), "x");
        assert_eq!(at("a/b").child_path("x"), "a/b/x");
        assert_eq!(at("a/b").name(), "b");
        assert_eq!(at("a").name(), "a");
    }

    #[test]
    fn permanent_delete_rule() {
        let mut l = at("a");
        assert!(l.may_delete_permanently());
        l.space_permission = Some("write".into());
        assert!(!l.may_delete_permanently());
        l.space_permission = Some("admin".into());
        assert!(l.may_delete_permanently());
    }
}
