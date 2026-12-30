pub mod admin;
pub mod app;
pub mod auth;
pub mod capabilities;
pub mod changes;
pub mod deleted_spaces;
pub mod device_pages;
pub mod devices;
pub mod download;
pub mod e2ee;
pub mod encryption;
pub mod files;
pub mod groups;
pub mod health;
pub mod integrity;
pub mod library;
pub mod pages;
pub mod recovery_keys;
pub mod recovery_pages;
pub mod security_pages;
pub mod spaces;
pub mod trash;
pub mod ui;

use rocket::fs::FileServer;
use rocket::Route;

pub fn all_routes() -> Vec<Route> {
    let mut routes = Vec::new();
    routes.extend(health::routes());
    routes.extend(capabilities::routes());
    routes.extend(auth::routes());
    routes.extend(devices::routes());
    routes.extend(library::routes());
    routes.extend(files::routes());
    routes.extend(changes::routes());
    routes.extend(integrity::routes());
    routes.extend(groups::routes());
    routes.extend(spaces::routes());
    routes.extend(pages::routes());
    routes.extend(ui::routes());
    routes.extend(admin::routes());
    routes.extend(trash::routes());
    routes.extend(deleted_spaces::routes());
    routes.extend(download::routes());
    routes.extend(encryption::routes());
    routes.extend(security_pages::routes());
    routes.extend(recovery_keys::routes());
    routes.extend(recovery_pages::routes());
    routes.extend(device_pages::routes());
    routes.extend(e2ee::routes());
    routes.extend(app::routes());
    routes
}

pub fn static_file_server() -> FileServer {
    FileServer::from("static")
}
