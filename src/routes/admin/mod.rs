//! Admin pages beyond the users-and-backups page in `routes::ui`.

mod backups;
mod overview;
mod settings;

use rocket::http::Status;
use rocket::Route;

use crate::models::user::User;

fn require_admin(user: &User) -> Result<(), Status> {
    if user.role == "admin" {
        Ok(())
    } else {
        Err(Status::Forbidden)
    }
}

pub fn routes() -> Vec<Route> {
    let mut routes = overview::routes();
    routes.extend(backups::routes());
    routes.extend(settings::routes());
    routes
}
