//! `GET /api/v1/changes`: the change feed for sync clients (#98).

use rocket::serde::json::Json;
use rocket::Route;
use rocket::State;

use crate::config::AppConfig;
use crate::db::DbPool;
use crate::errors::AppError;
use crate::guards::SetupComplete;
use crate::services::change_feed::{self, FeedPage, FeedRequest};
use crate::services::unlock_state::UnlockState;

/// GET /api/v1/changes?cursor=&limit=&wait=
///
/// Without `cursor`: the current cursor and no items. With one: what changed
/// since, up to `limit` entries (default 500, at most 1000). `wait` (seconds,
/// at most 30) holds a request that finds nothing until something changes.
/// `410 cursor_expired` means list everything again and start over.
#[get("/api/v1/changes?<cursor>&<limit>&<wait>")]
pub async fn list_changes(
    pool: &State<DbPool>,
    config: &State<AppConfig>,
    unlock_state: &State<UnlockState>,
    user: SetupComplete,
    cursor: Option<&str>,
    limit: Option<i64>,
    wait: Option<u64>,
) -> Result<Json<FeedPage>, AppError> {
    let req = FeedRequest {
        cursor,
        limit,
        wait_secs: wait,
    };
    let page = change_feed::read(
        pool.inner(),
        config.inner(),
        unlock_state.inner(),
        &user.0.id,
        req,
    )
    .await?;
    Ok(Json(page))
}

pub fn routes() -> Vec<Route> {
    routes![list_changes]
}
