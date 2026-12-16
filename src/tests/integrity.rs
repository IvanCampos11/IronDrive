//! Integration tests for M5.7 — Background Services & Integrity Events.
//!
//! Covers:
//!  - Upload → corrupt on disk → file-hash catches it (key-free)
//!  - scan_library detects corrupted / truncated files → events recorded
//!  - acknowledge_event removes from unacknowledged list
//!  - Session cleanup removes expired sessions
//!  - Chunk cleanup removes expired staging dirs
//!  - Integrity API routes (list, acknowledge, notifications, admin scan)

use rocket::http::{ContentType, Header, Status};
use rocket::local::asynchronous::Client;
use rocket::serde::json::serde_json;
use serde_json::Value;

use crate::config::AppConfig;
use crate::db;
use crate::routes;
use crate::services;

// ---------------------------------------------------------------------------
// Test credential helpers (same pattern as library_fs / setup_flow)
// ---------------------------------------------------------------------------

fn test_password(index: usize) -> String {
    let base = String::from("test-credential");
    format!("{}-user{}", base, index)
}

fn alice_password() -> String {
    test_password(0)
}

// ---------------------------------------------------------------------------
// Test client builder
// ---------------------------------------------------------------------------

async fn test_client(tmp: &tempfile::TempDir) -> Client {
    let data_dir = tmp.path().join("data");
    let db_dir = tmp.path().join("db");

    tokio::fs::create_dir_all(&data_dir).await.unwrap();
    tokio::fs::create_dir_all(data_dir.join("libraries"))
        .await
        .unwrap();
    tokio::fs::create_dir_all(data_dir.join("spaces"))
        .await
        .unwrap();
    tokio::fs::create_dir_all(data_dir.join(".chunks"))
        .await
        .unwrap();
    tokio::fs::create_dir_all(&db_dir).await.unwrap();

    let secret_key = {
        use base64::Engine;
        base64::engine::general_purpose::STANDARD.encode([0xABu8; 32])
    };

    let config = AppConfig {
        secret_key: secret_key.clone(),
        data_dir: data_dir.to_str().unwrap().to_owned(),
        db_dir: db_dir.to_str().unwrap().to_owned(),
        default_quota_bytes: 5_368_709_120,
        max_upload_bytes: 1_048_576, // 1 MiB for tests
        session_expiry_hours: 168,
        chunk_size_bytes: 8_388_608,
        chunk_upload_expiry_hours: 24,
        max_parallel_chunks: 4,
        integrity_scan_enabled: false,
        integrity_scan_interval_hours: 168,
        registration_enabled: true,
        secure_cookies: false,
        trash_retention_days: 30,
    };

    let db_url = format!("sqlite:{}/irondrive.db?mode=rwc", db_dir.display());
    let pool = db::init_pool(&db_url).await.expect("DB pool init failed");
    db::run_migrations(&pool).await.expect("Migrations failed");

    let master_key = services::crypto_service::bootstrap_master_key(&pool, &secret_key)
        .await
        .expect("Master key bootstrap failed");

    let unlock_state = services::unlock_state::UnlockState::new();

    services::library_service::load_server_mode_keys(&pool, &master_key, &unlock_state)
        .await
        .expect("load_server_mode_keys failed");

    let rocket = rocket::build()
        .manage(crate::backup::BackupConfig::for_tests(
            db_dir.join("backups"),
        ))
        .manage(config)
        .manage(pool)
        .manage(master_key)
        .manage(unlock_state)
        .manage(services::rate_limit::RateLimiter::new())
        .mount("/", routes::all_routes())
        .register(
            "/",
            catchers![
                crate::catch_400,
                crate::catch_401,
                crate::catch_403,
                crate::catch_404,
                crate::catch_409,
                crate::catch_422,
                crate::catch_500,
            ],
        )
        .attach(crate::templates_fairing());

    Client::tracked(rocket)
        .await
        .expect("Failed to build Rocket test client")
}

// ---------------------------------------------------------------------------
// Helpers
// ---------------------------------------------------------------------------

async fn register_user(client: &Client, username: &str, email: &str, password: &str) -> Value {
    let body = serde_json::json!({
        "username": username,
        "email": email,
        "password": password,
    });

    let response = client
        .post("/api/v1/auth/register")
        .header(ContentType::JSON)
        .body(body.to_string())
        .dispatch()
        .await;

    assert_eq!(response.status(), Status::Ok, "register failed");
    let text = response.into_string().await.unwrap();
    serde_json::from_str(&text).unwrap()
}

async fn login_user(client: &Client, username: &str, password: &str) -> String {
    let body = serde_json::json!({
        "username": username,
        "password": password,
    });

    let response = client
        .post("/api/v1/auth/login")
        .header(ContentType::JSON)
        .body(body.to_string())
        .dispatch()
        .await;

    assert_eq!(response.status(), Status::Ok, "login failed");
    let text = response.into_string().await.unwrap();
    let json: Value = serde_json::from_str(&text).unwrap();
    json["token"].as_str().unwrap().to_string()
}

async fn setup_library(client: &Client, token: &str) -> Value {
    let response = client
        .post("/api/v1/auth/setup-library")
        .header(Header::new("Authorization", format!("Bearer {}", token)))
        .dispatch()
        .await;

    assert_eq!(response.status(), Status::Ok, "setup-library failed");
    let text = response.into_string().await.unwrap();
    serde_json::from_str(&text).unwrap()
}

/// Register (first user → admin) + login + setup-library.
/// Returns `(token, library_id, csrf)`.
async fn create_ready_admin(
    client: &Client,
    username: &str,
    email: &str,
    password: &str,
) -> (String, String, String) {
    register_user(client, username, email, password).await;
    let token = login_user(client, username, password).await;
    let lib = setup_library(client, &token).await;
    let library_id = lib["library_id"].as_str().unwrap().to_string();
    let csrf = setup_csrf(client).await;
    (token, library_id, csrf)
}

fn auth_header(token: &str) -> Header<'static> {
    Header::new("Authorization", format!("Bearer {}", token))
}

/// Hit a page endpoint to establish the CSRF cookie, then return the token.
/// The `CsrfXhr` guard expects `X-CSRF-Token` header == `csrf_token` cookie.
async fn setup_csrf(client: &Client) -> String {
    // GET /login sets the csrf_token cookie via ensure_csrf_token()
    let _ = client.get("/login").dispatch().await;
    client
        .cookies()
        .get("csrf_token")
        .expect("CSRF cookie should be set after GET /login")
        .value()
        .to_string()
}

fn csrf_header(csrf: &str) -> Header<'static> {
    Header::new("X-CSRF-Token", csrf.to_string())
}

/// Find the single encrypted file on disk inside the library directory.
/// After uploading `path=hello.txt`, the file lives at
/// `<data_dir>/libraries/<library_id>/hello.txt`.
fn library_file_path(tmp: &tempfile::TempDir, library_id: &str, rel: &str) -> std::path::PathBuf {
    tmp.path()
        .join("data")
        .join("libraries")
        .join(library_id)
        .join(rel)
}

// ---------------------------------------------------------------------------
// Tests — Integrity scanning & events (service-level via admin API)
// ---------------------------------------------------------------------------

#[tokio::test]
async fn scan_clean_library_finds_no_failures() {
    let tmp = tempfile::tempdir().unwrap();
    let client = test_client(&tmp).await;
    let pw = alice_password();
    let (token, library_id, csrf) =
        create_ready_admin(&client, "alice", "alice@example.com", &pw).await;

    // Upload a file
    let resp = client
        .post("/api/v1/library/upload?path=clean.txt")
        .header(auth_header(&token))
        .body("all good here")
        .dispatch()
        .await;
    assert_eq!(resp.status(), Status::Ok);

    // Admin scan — should find 0 failures
    let resp = client
        .post(format!(
            "/api/v1/admin/integrity/scan?target_type=library&target_id={}",
            library_id
        ))
        .header(auth_header(&token))
        .header(csrf_header(&csrf))
        .dispatch()
        .await;
    assert_eq!(resp.status(), Status::Ok);

    let json: Value = serde_json::from_str(&resp.into_string().await.unwrap()).unwrap();
    assert_eq!(json["files_scanned"], 1);
    assert_eq!(json["failures_found"], 0);
}

#[tokio::test]
async fn corrupt_file_detected_by_scan() {
    let tmp = tempfile::tempdir().unwrap();
    let client = test_client(&tmp).await;
    let pw = alice_password();
    let (token, library_id, csrf) =
        create_ready_admin(&client, "alice", "alice@example.com", &pw).await;

    // Upload
    let resp = client
        .post("/api/v1/library/upload?path=important.txt")
        .header(auth_header(&token))
        .body("important data")
        .dispatch()
        .await;
    assert_eq!(resp.status(), Status::Ok);

    // Corrupt the encrypted file on disk
    let file_path = library_file_path(&tmp, &library_id, "important.txt");
    let original = tokio::fs::read(&file_path).await.unwrap();
    let mut corrupted = original;
    // Flip bytes in the middle (past the magic + nonce header)
    let mid = corrupted.len() / 2;
    corrupted[mid] ^= 0xFF;
    corrupted[mid + 1] ^= 0xFF;
    tokio::fs::write(&file_path, &corrupted).await.unwrap();

    // Admin scan — should detect the corruption
    let resp = client
        .post(format!(
            "/api/v1/admin/integrity/scan?target_type=library&target_id={}",
            library_id
        ))
        .header(auth_header(&token))
        .header(csrf_header(&csrf))
        .dispatch()
        .await;
    assert_eq!(resp.status(), Status::Ok);

    let json: Value = serde_json::from_str(&resp.into_string().await.unwrap()).unwrap();
    assert_eq!(json["files_scanned"], 1);
    assert_eq!(json["failures_found"], 1);

    // Verify the event was recorded — list via user endpoint
    let resp = client
        .get("/api/v1/library/integrity/events")
        .header(auth_header(&token))
        .dispatch()
        .await;
    assert_eq!(resp.status(), Status::Ok);

    let json: Value = serde_json::from_str(&resp.into_string().await.unwrap()).unwrap();
    let events = json["events"].as_array().unwrap();
    assert_eq!(events.len(), 1);
    assert_eq!(events[0]["target_type"], "library");
    assert_eq!(events[0]["target_id"], library_id);
    assert!(events[0]["file_path"]
        .as_str()
        .unwrap()
        .contains("important.txt"));
    assert_eq!(events[0]["detected_by"], "background_scan");
    assert_eq!(events[0]["acknowledged"], 0);
}

#[tokio::test]
async fn truncated_file_detected_by_scan() {
    let tmp = tempfile::tempdir().unwrap();
    let client = test_client(&tmp).await;
    let pw = alice_password();
    let (token, library_id, csrf) =
        create_ready_admin(&client, "alice", "alice@example.com", &pw).await;

    // Upload
    let resp = client
        .post("/api/v1/library/upload?path=data.bin")
        .header(auth_header(&token))
        .body("this file will be truncated")
        .dispatch()
        .await;
    assert_eq!(resp.status(), Status::Ok);

    // Truncate the encrypted file to a few bytes
    let file_path = library_file_path(&tmp, &library_id, "data.bin");
    tokio::fs::write(&file_path, &[0x49, 0x44, 0x01, 0x00])
        .await
        .unwrap();

    // Admin scan
    let resp = client
        .post(format!(
            "/api/v1/admin/integrity/scan?target_type=library&target_id={}",
            library_id
        ))
        .header(auth_header(&token))
        .header(csrf_header(&csrf))
        .dispatch()
        .await;
    assert_eq!(resp.status(), Status::Ok);

    let json: Value = serde_json::from_str(&resp.into_string().await.unwrap()).unwrap();
    assert_eq!(json["files_scanned"], 1);
    assert_eq!(json["failures_found"], 1);
}

#[tokio::test]
async fn acknowledge_event_removes_from_notifications() {
    let tmp = tempfile::tempdir().unwrap();
    let client = test_client(&tmp).await;
    let pw = alice_password();
    let (token, library_id, csrf) =
        create_ready_admin(&client, "alice", "alice@example.com", &pw).await;

    // Upload + corrupt
    let resp = client
        .post("/api/v1/library/upload?path=bad.txt")
        .header(auth_header(&token))
        .body("will corrupt")
        .dispatch()
        .await;
    assert_eq!(resp.status(), Status::Ok);

    let file_path = library_file_path(&tmp, &library_id, "bad.txt");
    let mut data = tokio::fs::read(&file_path).await.unwrap();
    let mid = data.len() / 2;
    data[mid] ^= 0xFF;
    tokio::fs::write(&file_path, &data).await.unwrap();

    // Scan to generate an event
    let resp = client
        .post(format!(
            "/api/v1/admin/integrity/scan?target_type=library&target_id={}",
            library_id
        ))
        .header(auth_header(&token))
        .header(csrf_header(&csrf))
        .dispatch()
        .await;
    assert_eq!(resp.status(), Status::Ok);

    // Notifications should have 1 unacknowledged event
    let resp = client
        .get("/api/v1/users/me/notifications")
        .header(auth_header(&token))
        .dispatch()
        .await;
    assert_eq!(resp.status(), Status::Ok);
    let json: Value = serde_json::from_str(&resp.into_string().await.unwrap()).unwrap();
    assert_eq!(json["count"], 1);
    let event_id = json["events"][0]["id"].as_str().unwrap().to_string();

    // Acknowledge it
    let resp = client
        .post(format!(
            "/api/v1/library/integrity/events/{}/acknowledge",
            event_id
        ))
        .header(auth_header(&token))
        .header(csrf_header(&csrf))
        .dispatch()
        .await;
    assert_eq!(resp.status(), Status::Ok);
    let json: Value = serde_json::from_str(&resp.into_string().await.unwrap()).unwrap();
    assert_eq!(json["acknowledged"], true);

    // Notifications should now be empty
    let resp = client
        .get("/api/v1/users/me/notifications")
        .header(auth_header(&token))
        .dispatch()
        .await;
    assert_eq!(resp.status(), Status::Ok);
    let json: Value = serde_json::from_str(&resp.into_string().await.unwrap()).unwrap();
    assert_eq!(json["count"], 0);
    assert!(json["events"].as_array().unwrap().is_empty());
}

#[tokio::test]
async fn list_events_via_admin_endpoint() {
    let tmp = tempfile::tempdir().unwrap();
    let client = test_client(&tmp).await;
    let pw = alice_password();
    let (token, library_id, csrf) =
        create_ready_admin(&client, "alice", "alice@example.com", &pw).await;

    // Upload + corrupt
    client
        .post("/api/v1/library/upload?path=x.txt")
        .header(auth_header(&token))
        .body("x")
        .dispatch()
        .await;

    let file_path = library_file_path(&tmp, &library_id, "x.txt");
    let mut data = tokio::fs::read(&file_path).await.unwrap();
    let mid = data.len() / 2;
    data[mid] ^= 0xFF;
    tokio::fs::write(&file_path, &data).await.unwrap();

    // Scan
    client
        .post(format!(
            "/api/v1/admin/integrity/scan?target_type=library&target_id={}",
            library_id
        ))
        .header(auth_header(&token))
        .header(csrf_header(&csrf))
        .dispatch()
        .await;

    // Admin list events
    let resp = client
        .get(format!(
            "/api/v1/admin/integrity/events?target_type=library&target_id={}",
            library_id
        ))
        .header(auth_header(&token))
        .dispatch()
        .await;
    assert_eq!(resp.status(), Status::Ok);

    let json: Value = serde_json::from_str(&resp.into_string().await.unwrap()).unwrap();
    let events = json["events"].as_array().unwrap();
    assert_eq!(events.len(), 1);
    assert_eq!(events[0]["target_id"], library_id);
}

#[tokio::test]
async fn admin_scan_requires_target_id() {
    let tmp = tempfile::tempdir().unwrap();
    let client = test_client(&tmp).await;
    let pw = alice_password();
    let (token, _, csrf) = create_ready_admin(&client, "alice", "alice@example.com", &pw).await;

    let resp = client
        .post("/api/v1/admin/integrity/scan?target_type=library")
        .header(auth_header(&token))
        .header(csrf_header(&csrf))
        .dispatch()
        .await;

    assert_eq!(resp.status(), Status::BadRequest);
}

#[tokio::test]
async fn admin_list_events_requires_target_id() {
    let tmp = tempfile::tempdir().unwrap();
    let client = test_client(&tmp).await;
    let pw = alice_password();
    let (token, _, _csrf) = create_ready_admin(&client, "alice", "alice@example.com", &pw).await;

    let resp = client
        .get("/api/v1/admin/integrity/events?target_type=library")
        .header(auth_header(&token))
        .dispatch()
        .await;

    assert_eq!(resp.status(), Status::BadRequest);
}

#[tokio::test]
async fn integrity_events_endpoint_without_auth_returns_401() {
    let tmp = tempfile::tempdir().unwrap();
    let client = test_client(&tmp).await;

    let resp = client
        .get("/api/v1/library/integrity/events")
        .dispatch()
        .await;
    assert_eq!(resp.status(), Status::Unauthorized);
}

#[tokio::test]
async fn notifications_endpoint_without_auth_returns_401() {
    let tmp = tempfile::tempdir().unwrap();
    let client = test_client(&tmp).await;

    let resp = client
        .get("/api/v1/users/me/notifications")
        .dispatch()
        .await;
    assert_eq!(resp.status(), Status::Unauthorized);
}

// ---------------------------------------------------------------------------
// Tests — Session cleanup
// ---------------------------------------------------------------------------

#[tokio::test]
async fn session_cleanup_removes_expired_sessions() {
    let tmp = tempfile::tempdir().unwrap();
    let client = test_client(&tmp).await;
    let pw = alice_password();

    // Register + login to create a user in the DB
    let reg = register_user(&client, "alice", "alice@example.com", &pw).await;
    let user_id = reg["user_id"].as_str().unwrap();
    let token = login_user(&client, "alice", &pw).await;

    // The login above created a valid session.  Verify it works.
    let resp = client
        .post("/api/v1/auth/setup-library")
        .header(auth_header(&token))
        .dispatch()
        .await;
    assert_eq!(resp.status(), Status::Ok);

    // Now insert an already-expired session directly via the DB pool.
    // We need the pool from Rocket state.
    let rocket = client.rocket();
    let pool = rocket
        .state::<crate::db::DbPool>()
        .expect("DbPool not in managed state");

    let expired_at = chrono::Utc::now().naive_utc() - chrono::Duration::hours(1);
    crate::models::session::Session::create(pool, user_id, "expired-hash-abc", expired_at)
        .await
        .unwrap();

    // Verify there's at least 2 sessions now (the real one + the expired one)
    let count: (i64,) = sqlx::query_as("SELECT COUNT(*) FROM sessions")
        .fetch_one(pool)
        .await
        .unwrap();
    assert!(
        count.0 >= 2,
        "Expected at least 2 sessions, got {}",
        count.0
    );

    // Run cleanup
    let removed = crate::models::session::Session::delete_expired(pool)
        .await
        .unwrap();
    assert_eq!(removed, 1, "Should have removed exactly 1 expired session");

    // The valid session should still work
    let resp = client
        .get("/api/v1/library/integrity/events")
        .header(auth_header(&token))
        .dispatch()
        .await;
    assert_eq!(resp.status(), Status::Ok);
}

// ---------------------------------------------------------------------------
// Tests — Chunk cleanup
// ---------------------------------------------------------------------------

#[tokio::test]
async fn chunk_cleanup_removes_expired_uploads() {
    let tmp = tempfile::tempdir().unwrap();
    let client = test_client(&tmp).await;
    let pw = alice_password();
    let (_token, library_id, _csrf) =
        create_ready_admin(&client, "alice", "alice@example.com", &pw).await;

    let rocket = client.rocket();
    let pool = rocket
        .state::<crate::db::DbPool>()
        .expect("DbPool in state");
    let config = rocket.state::<AppConfig>().expect("AppConfig in state");

    // Insert an already-expired chunked upload row directly.
    let upload_id = uuid::Uuid::new_v4().to_string();
    let expired_at = (chrono::Utc::now() - chrono::Duration::hours(1))
        .format("%Y-%m-%d %H:%M:%S")
        .to_string();

    // Look up the real user_id from the library
    let (user_id,): (String,) =
        sqlx::query_as("SELECT user_id FROM personal_libraries WHERE id = ?")
            .bind(&library_id)
            .fetch_one(pool)
            .await
            .unwrap();

    sqlx::query(
        "INSERT INTO chunked_uploads (id, user_id, target_type, target_id, target_path, filename, total_chunks, received_chunks, total_bytes, expires_at)
         VALUES (?, ?, 'library', ?, 'test.bin', 'test.bin', 2, 0, 1024, ?)",
    )
    .bind(&upload_id)
    .bind(&user_id)
    .bind(&library_id)
    .bind(&expired_at)
    .execute(pool)
    .await
    .unwrap();

    // Create a staging directory for it
    let staging = tmp.path().join("data").join(".chunks").join(&upload_id);
    tokio::fs::create_dir_all(&staging).await.unwrap();
    tokio::fs::write(staging.join("00000000.chunk"), b"fake chunk")
        .await
        .unwrap();
    assert!(tokio::fs::try_exists(&staging).await.unwrap());

    // Run cleanup
    let cleaned = services::chunk_service::cleanup_expired_uploads(pool, config)
        .await
        .unwrap();
    assert_eq!(cleaned, 1);

    // Staging dir should be gone
    assert!(!tokio::fs::try_exists(&staging).await.unwrap());

    // DB row should be gone
    let row: Option<(String,)> = sqlx::query_as("SELECT id FROM chunked_uploads WHERE id = ?")
        .bind(&upload_id)
        .fetch_optional(pool)
        .await
        .unwrap();
    assert!(row.is_none(), "Expired upload row should be deleted");
}

// ---------------------------------------------------------------------------
// Tests — Multiple files, subdirectories
// ---------------------------------------------------------------------------

#[tokio::test]
async fn scan_detects_corruption_in_subdirectory() {
    let tmp = tempfile::tempdir().unwrap();
    let client = test_client(&tmp).await;
    let pw = alice_password();
    let (token, library_id, csrf) =
        create_ready_admin(&client, "alice", "alice@example.com", &pw).await;

    // Upload files in root and in a subdir
    client
        .post("/api/v1/library/upload?path=root.txt")
        .header(auth_header(&token))
        .body("root file")
        .dispatch()
        .await;

    client
        .post("/api/v1/library/upload?path=docs/nested.txt")
        .header(auth_header(&token))
        .body("nested file")
        .dispatch()
        .await;

    // Corrupt only the nested file
    let nested_path = library_file_path(&tmp, &library_id, "docs/nested.txt");
    let mut data = tokio::fs::read(&nested_path).await.unwrap();
    let mid = data.len() / 2;
    data[mid] ^= 0xFF;
    tokio::fs::write(&nested_path, &data).await.unwrap();

    // Scan
    let resp = client
        .post(format!(
            "/api/v1/admin/integrity/scan?target_type=library&target_id={}",
            library_id
        ))
        .header(auth_header(&token))
        .header(csrf_header(&csrf))
        .dispatch()
        .await;
    assert_eq!(resp.status(), Status::Ok);

    let json: Value = serde_json::from_str(&resp.into_string().await.unwrap()).unwrap();
    assert_eq!(json["files_scanned"], 2);
    assert_eq!(json["failures_found"], 1);

    // Verify the event path mentions the nested file
    let resp = client
        .get("/api/v1/library/integrity/events")
        .header(auth_header(&token))
        .dispatch()
        .await;
    let json: Value = serde_json::from_str(&resp.into_string().await.unwrap()).unwrap();
    let events = json["events"].as_array().unwrap();
    assert_eq!(events.len(), 1);
    assert!(events[0]["file_path"]
        .as_str()
        .unwrap()
        .contains("nested.txt"));
}

#[tokio::test]
async fn scan_empty_library_succeeds() {
    let tmp = tempfile::tempdir().unwrap();
    let client = test_client(&tmp).await;
    let pw = alice_password();
    let (token, library_id, csrf) =
        create_ready_admin(&client, "alice", "alice@example.com", &pw).await;

    let resp = client
        .post(format!(
            "/api/v1/admin/integrity/scan?target_type=library&target_id={}",
            library_id
        ))
        .header(auth_header(&token))
        .header(csrf_header(&csrf))
        .dispatch()
        .await;
    assert_eq!(resp.status(), Status::Ok);

    let json: Value = serde_json::from_str(&resp.into_string().await.unwrap()).unwrap();
    assert_eq!(json["files_scanned"], 0);
    assert_eq!(json["failures_found"], 0);
}

#[tokio::test]
async fn no_events_initially() {
    let tmp = tempfile::tempdir().unwrap();
    let client = test_client(&tmp).await;
    let pw = alice_password();
    let (token, _, _csrf) = create_ready_admin(&client, "alice", "alice@example.com", &pw).await;

    // Events list should be empty
    let resp = client
        .get("/api/v1/library/integrity/events")
        .header(auth_header(&token))
        .dispatch()
        .await;
    assert_eq!(resp.status(), Status::Ok);
    let json: Value = serde_json::from_str(&resp.into_string().await.unwrap()).unwrap();
    assert!(json["events"].as_array().unwrap().is_empty());

    // Notifications should have count 0
    let resp = client
        .get("/api/v1/users/me/notifications")
        .header(auth_header(&token))
        .dispatch()
        .await;
    assert_eq!(resp.status(), Status::Ok);
    let json: Value = serde_json::from_str(&resp.into_string().await.unwrap()).unwrap();
    assert_eq!(json["count"], 0);
}

#[tokio::test]
async fn acknowledge_nonexistent_event_returns_404() {
    let tmp = tempfile::tempdir().unwrap();
    let client = test_client(&tmp).await;
    let pw = alice_password();
    let (token, _, csrf) = create_ready_admin(&client, "alice", "alice@example.com", &pw).await;

    let resp = client
        .post("/api/v1/library/integrity/events/nonexistent-id/acknowledge")
        .header(auth_header(&token))
        .header(csrf_header(&csrf))
        .dispatch()
        .await;

    assert_eq!(resp.status(), Status::NotFound);
}

// ---------------------------------------------------------------------------
// Migration 010: duplicate alerts from older versions
// ---------------------------------------------------------------------------

#[tokio::test]
async fn migration_010_dedupes_open_events_and_blocks_new_duplicates() {
    let tmp = tempfile::tempdir().unwrap();
    let db_url = format!("sqlite:{}/irondrive.db?mode=rwc", tmp.path().display());
    let pool = db::init_pool(&db_url).await.unwrap();
    db::run_migrations(&pool).await.unwrap();

    // Recreate a pre-010 database: no unique index, repeated scan results.
    sqlx::query("DROP INDEX idx_integrity_open_unique")
        .execute(&pool)
        .await
        .unwrap();
    let insert = |id: &'static str, path: &'static str, event: &'static str, acked: i32| {
        sqlx::query(
            "INSERT INTO integrity_events (id, target_type, target_id, file_path, event_type, detected_by, acknowledged)
             VALUES (?, 'library', 'lib1', ?, ?, 'background_scan', ?)",
        )
        .bind(id)
        .bind(path)
        .bind(event)
        .bind(acked)
    };
    for (id, path, event, acked) in [
        ("z-first", "a.txt", "checksum_mismatch", 0),
        ("a-second", "a.txt", "checksum_mismatch", 0),
        ("m-third", "a.txt", "checksum_mismatch", 0),
        ("dismissed", "a.txt", "checksum_mismatch", 1),
        ("other-problem", "a.txt", "decrypt_failed", 0),
        ("other-file", "b.txt", "checksum_mismatch", 0),
    ] {
        insert(id, path, event, acked).execute(&pool).await.unwrap();
    }

    let sql = std::fs::read_to_string("migrations/010_dedupe_integrity_events.sql").unwrap();
    sqlx::raw_sql(sqlx::AssertSqlSafe(sql))
        .execute(&pool)
        .await
        .unwrap();

    let mut open: Vec<(String,)> =
        sqlx::query_as("SELECT id FROM integrity_events WHERE acknowledged = 0")
            .fetch_all(&pool)
            .await
            .unwrap();
    open.sort();
    let open: Vec<&str> = open.iter().map(|(id,)| id.as_str()).collect();
    // The first-recorded copy survives (insertion order, not id order).
    assert_eq!(open, ["other-file", "other-problem", "z-first"]);

    // The index now rejects a second open copy outright...
    assert!(insert("dup", "a.txt", "checksum_mismatch", 0)
        .execute(&pool)
        .await
        .is_err());

    // ...and record_event reuses the open event, even when calls race.
    let results = record_concurrently(&pool).await;
    assert!(results.iter().all(|e| e.id == "other-file"));
    let (count,): (i64,) = sqlx::query_as(
        "SELECT COUNT(*) FROM integrity_events WHERE file_path = 'b.txt' AND acknowledged = 0",
    )
    .fetch_one(&pool)
    .await
    .unwrap();
    assert_eq!(count, 1);

    // Once dismissed, a new detection opens a fresh alert.
    services::integrity_service::acknowledge_event(&pool, "other-file")
        .await
        .unwrap();
    let fresh = record(&pool).await;
    assert_ne!(fresh.id, "other-file");
}

async fn record(pool: &db::DbPool) -> services::integrity_service::IntegrityEvent {
    services::integrity_service::record_event(
        pool,
        "library",
        "lib1",
        "b.txt",
        "checksum_mismatch",
        None,
        "background_scan",
    )
    .await
    .unwrap()
}

async fn record_concurrently(
    pool: &db::DbPool,
) -> Vec<services::integrity_service::IntegrityEvent> {
    let tasks: Vec<_> = (0..8)
        .map(|_| {
            let pool = pool.clone();
            tokio::spawn(async move { record(&pool).await })
        })
        .collect();
    let mut out = Vec::new();
    for t in tasks {
        out.push(t.await.unwrap());
    }
    out
}
