//! Deleted spaces in the trash: restore or delete for good, from the trash
//! page (session + CSRF form) and the API (token auth). Who may see a deleted
//! space is decided in `services::deleted_spaces`; everyone else gets 404.

// Flash<Redirect> on both sides, as in the other page handlers.
#![allow(clippy::result_large_err)]

use rocket::form::Form;
use rocket::http::{CookieJar, Status};
use rocket::response::{Flash, Redirect};
use rocket::serde::json::Json;
use rocket::Route;
use rocket::State;
use serde::Serialize;

use crate::config::AppConfig;
use crate::db::DbPool;
use crate::errors::AppError;
use crate::guards::csrf_guard::validate_csrf;
use crate::guards::session_guard::SessionSetupComplete;
use crate::guards::SetupComplete;
use crate::routes::pages::CsrfOnlyForm;
use crate::services::deleted_spaces::{self, DeletedSpace};
use crate::services::unlock_state::UnlockState;

#[derive(Serialize)]
pub struct RestoredSpace {
    pub id: String,
    pub name: String,
}

fn back_to_trash(msg: &str) -> Flash<Redirect> {
    Flash::error(Redirect::to("/trash"), msg.to_string())
}

// ---------------------------------------------------------------------------
// Browser
// ---------------------------------------------------------------------------

#[post("/trash/spaces/<space_id>/restore", data = "<form>")]
pub async fn restore_submit(
    pool: &State<DbPool>,
    cookies: &CookieJar<'_>,
    user: SessionSetupComplete,
    space_id: &str,
    form: Form<CsrfOnlyForm>,
) -> Result<Flash<Redirect>, Flash<Redirect>> {
    validate_csrf(cookies, &form.csrf_token)
        .map_err(|_| back_to_trash("Invalid request. Please try again."))?;
    match deleted_spaces::restore(pool.inner(), &user.0.id, space_id).await {
        Ok(space) => Ok(Flash::success(
            Redirect::to(format!("/spaces/{}", space.id)),
            format!("Space \"{}\" restored.", space.name),
        )),
        Err(AppError::NotFound) => Err(back_to_trash("That space is no longer in the trash.")),
        Err(_) => Err(back_to_trash("Failed to restore the space.")),
    }
}

#[post("/trash/spaces/<space_id>/delete", data = "<form>")]
pub async fn delete_submit(
    pool: &State<DbPool>,
    config: &State<AppConfig>,
    unlock_state: &State<UnlockState>,
    cookies: &CookieJar<'_>,
    user: SessionSetupComplete,
    space_id: &str,
    form: Form<CsrfOnlyForm>,
) -> Result<Flash<Redirect>, Flash<Redirect>> {
    validate_csrf(cookies, &form.csrf_token)
        .map_err(|_| back_to_trash("Invalid request. Please try again."))?;
    match deleted_spaces::delete_forever(
        pool.inner(),
        config.inner(),
        unlock_state.inner(),
        &user.0.id,
        space_id,
    )
    .await
    {
        Ok(()) => Ok(Flash::success(
            Redirect::to("/trash"),
            "Space deleted forever.",
        )),
        Err(AppError::NotFound) => Err(back_to_trash("That space is no longer in the trash.")),
        Err(_) => Err(back_to_trash("Failed to delete the space.")),
    }
}

// ---------------------------------------------------------------------------
// API
// ---------------------------------------------------------------------------

#[get("/api/v1/trash/spaces")]
pub async fn api_list(
    pool: &State<DbPool>,
    user: SetupComplete,
) -> Result<Json<Vec<DeletedSpace>>, AppError> {
    Ok(Json(
        deleted_spaces::list_for_user(pool.inner(), &user.0.id).await?,
    ))
}

#[post("/api/v1/trash/spaces/<space_id>/restore")]
pub async fn api_restore(
    pool: &State<DbPool>,
    user: SetupComplete,
    space_id: &str,
) -> Result<Json<RestoredSpace>, AppError> {
    let space = deleted_spaces::restore(pool.inner(), &user.0.id, space_id).await?;
    Ok(Json(RestoredSpace {
        id: space.id,
        name: space.name,
    }))
}

#[delete("/api/v1/trash/spaces/<space_id>")]
pub async fn api_delete_forever(
    pool: &State<DbPool>,
    config: &State<AppConfig>,
    unlock_state: &State<UnlockState>,
    user: SetupComplete,
    space_id: &str,
) -> Result<Status, AppError> {
    deleted_spaces::delete_forever(
        pool.inner(),
        config.inner(),
        unlock_state.inner(),
        &user.0.id,
        space_id,
    )
    .await?;
    Ok(Status::NoContent)
}

pub fn routes() -> Vec<Route> {
    routes![
        restore_submit,
        delete_submit,
        api_list,
        api_restore,
        api_delete_forever
    ]
}
