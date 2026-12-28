//! End-to-end encrypted accounts, driven by a native test client built on
//! `irondrive-crypto` (`client.rs`).

mod accounts;
mod client;
mod devices;
mod drive;
mod files;
mod new_device;
mod pairing;
mod reauth;
mod recovery;
mod safety;
mod store_safety;
mod uploads;

use rocket::http::{ContentType, Status};
use rocket::local::asynchronous::Client;
use rocket::serde::json::serde_json::{self, json, Value};

use super::library_fs::{auth_header, create_ready_user};
use crate::config::AppConfig;
use crate::services::e2ee::E2eeSettings;
use crate::{db, routes, services};

pub use client::Account;

/// Passes the strength rule (`irondrive_crypto::strength`).
pub const PASSWORD: &str = "vivid otter quartz harbor 1988 lantern";
pub const NEW_PASSWORD: &str = "copper meadow violin 4711 glacier tram";

/// A server like the one in `library_fs`, with E2EE on or off.
pub async fn server(tmp: &tempfile::TempDir, e2ee: bool) -> Client {
    server_with(tmp, e2ee, Setup::default()).await
}

/// How [`server_with`] differs from [`server`].
pub struct Setup {
    pub chunk_size_bytes: u64,
    /// Another server's data folder (its blob store), instead of one in `tmp`.
    pub data_dir: Option<std::path::PathBuf>,
    /// A database file to start from (e.g. an older copy).
    pub db_file: Option<std::path::PathBuf>,
}

impl Default for Setup {
    fn default() -> Self {
        Setup {
            chunk_size_bytes: 8_388_608,
            data_dir: None,
            db_file: None,
        }
    }
}

pub async fn server_with(tmp: &tempfile::TempDir, e2ee: bool, setup: Setup) -> Client {
    let data_dir = setup
        .data_dir
        .clone()
        .unwrap_or_else(|| tmp.path().join("data"));
    let db_dir = tmp.path().join("db");
    let chunk_size_bytes = setup.chunk_size_bytes;
    for dir in ["libraries", "spaces", ".chunks"] {
        tokio::fs::create_dir_all(data_dir.join(dir)).await.unwrap();
    }
    tokio::fs::create_dir_all(&db_dir).await.unwrap();
    if let Some(file) = &setup.db_file {
        tokio::fs::copy(file, db_dir.join("irondrive.db"))
            .await
            .unwrap();
    }
    let secret_key = {
        use base64::Engine;
        base64::engine::general_purpose::STANDARD.encode([0xCDu8; 32])
    };
    let config = AppConfig {
        secret_key: secret_key.clone(),
        data_dir: data_dir.to_str().unwrap().to_owned(),
        db_dir: db_dir.to_str().unwrap().to_owned(),
        default_quota_bytes: 5_368_709_120,
        max_upload_bytes: 1_048_576,
        session_expiry_hours: 168,
        chunk_size_bytes,
        chunk_upload_expiry_hours: 24,
        max_parallel_chunks: 4,
        integrity_scan_enabled: false,
        integrity_scan_interval_hours: 168,
        registration_enabled: true,
        secure_cookies: false,
        trash_retention_days: 30,
    };
    let db_url = format!("sqlite:{}/irondrive.db?mode=rwc", db_dir.display());
    let pool = db::init_pool(&db_url).await.unwrap();
    db::run_migrations(&pool).await.unwrap();
    let master_key = services::crypto_service::bootstrap_master_key(&pool, &secret_key)
        .await
        .unwrap();
    let unlock_state = services::unlock_state::UnlockState::new();
    services::library_service::load_server_mode_keys(&pool, &master_key, &unlock_state)
        .await
        .unwrap();
    let blobs = crate::services::blobs::Blobs::local(&config);
    crate::services::blobs::check_identity(&pool, blobs.store())
        .await
        .unwrap()
        .unwrap();
    let rocket = rocket::build()
        .manage(blobs)
        .manage(crate::backup::BackupConfig::for_tests(
            db_dir.join("backups"),
        ))
        .manage(config)
        .manage(pool)
        .manage(master_key)
        .manage(unlock_state)
        .manage(E2eeSettings { enabled: e2ee })
        .manage(services::rate_limit::RateLimiter::new())
        .mount("/", routes::all_routes())
        .register("/", crate::catchers::all())
        .attach(crate::templates_fairing());
    Client::tracked(rocket).await.unwrap()
}

async fn send(
    client: &Client,
    token: Option<&str>,
    method: &str,
    url: &str,
    body: Option<Value>,
) -> (Status, Value) {
    let mut req = match method {
        "POST" => client.post(url.to_string()),
        "DELETE" => client.delete(url.to_string()),
        _ => client.get(url.to_string()),
    };
    if let Some(t) = token {
        req = req.header(auth_header(t));
    }
    if let Some(b) = body {
        req = req.header(ContentType::JSON).body(b.to_string());
    }
    let r = req.dispatch().await;
    let status = r.status();
    let text = r.into_string().await.unwrap_or_default();
    (status, serde_json::from_str(&text).unwrap_or(Value::Null))
}

pub async fn get(client: &Client, token: &str, url: &str) -> (Status, Value) {
    send(client, Some(token), "GET", url, None).await
}

pub async fn post(client: &Client, token: &str, url: &str, body: Value) -> (Status, Value) {
    send(client, Some(token), "POST", url, Some(body)).await
}

pub async fn delete(client: &Client, token: &str, url: &str, body: Value) -> (Status, Value) {
    send(client, Some(token), "DELETE", url, Some(body)).await
}

/// A request without a token.
pub async fn anon(client: &Client, url: &str, body: Value) -> (Status, Value) {
    send(client, None, "POST", url, Some(body)).await
}

pub fn code(v: &Value) -> &str {
    v["error"]["code"].as_str().unwrap_or("")
}

/// A signed-in user with a library, not yet E2EE.
pub async fn user(client: &Client, name: &str) -> Account {
    let token = create_ready_user(client, name, &format!("{name}@example.com"), PASSWORD).await;
    let user_id = sqlx_user_id(client, name).await;
    Account::new(name, PASSWORD, &user_id, &token)
}

async fn sqlx_user_id(client: &Client, name: &str) -> String {
    let pool = client.rocket().state::<crate::db::DbPool>().unwrap();
    sqlx::query_scalar("SELECT id FROM users WHERE username = ?")
        .bind(name)
        .fetch_one(pool)
        .await
        .unwrap()
}

/// A user who turned on E2EE with the defaults.
pub async fn e2ee_user(client: &Client, name: &str) -> (Account, Value) {
    let mut account = user(client, name).await;
    let state = account.setup(client).await;
    (account, state)
}

/// Sign in with a plain password (the old login).
pub async fn password_login(client: &Client, name: &str, password: &str) -> (Status, Value) {
    anon(
        client,
        "/api/v1/auth/login",
        json!({ "username": name, "password": password }),
    )
    .await
}
