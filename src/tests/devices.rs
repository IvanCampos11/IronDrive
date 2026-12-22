//! Per-device tokens (#100).

use rocket::http::Status;
use rocket::local::asynchronous::Client;
use rocket::serde::json::serde_json::{json, Value};

use super::id_routes::{call, raw};
use super::library_fs::{auth_header, create_ready_user, test_client};
use crate::db::DbPool;
use crate::services::key_service;
use crate::services::unlock_state::UnlockState;

const PASSWORD: &str = "a long login password 123";

async fn device_login(client: &Client, name: &str, device: &str) -> (Status, Value) {
    let r = client
        .post("/api/v1/auth/login")
        .header(rocket::http::ContentType::JSON)
        .body(json!({ "username": name, "password": PASSWORD, "device_name": device }).to_string())
        .dispatch()
        .await;
    let s = r.status();
    let v = rocket::serde::json::serde_json::from_str(&r.into_string().await.unwrap())
        .unwrap_or(Value::Null);
    (s, v)
}

async fn device_token(client: &Client, name: &str, device: &str) -> String {
    let (s, v) = device_login(client, name, device).await;
    assert_eq!(s, Status::Ok, "{v}");
    v["token"].as_str().unwrap().to_string()
}

async fn devices(client: &Client, token: &str) -> Vec<Value> {
    let (s, v) = call(client, token, "GET", "/api/v1/devices", None).await;
    assert_eq!(s, Status::Ok, "{v}");
    v["devices"].as_array().unwrap().clone()
}

async fn list_files(client: &Client, token: &str) -> (Status, Value) {
    call(client, token, "GET", "/api/v1/library/list", None).await
}

#[tokio::test]
async fn signing_in_as_a_device_gives_a_lasting_token() {
    let tmp = tempfile::tempdir().unwrap();
    let client = test_client(&tmp).await;
    let session = create_ready_user(&client, "alice", "alice@example.com", PASSWORD).await;

    let (s, v) = device_login(&client, "alice", "  IronDrive Desktop on work-pc ").await;
    assert_eq!(s, Status::Ok, "{v}");
    let token = v["token"].as_str().unwrap();
    assert!(token.starts_with("idv1_"), "{token}");
    assert_eq!(v["user"]["username"], "alice");
    assert_eq!(v["setup_complete"], true);
    assert_eq!(v["device"]["name"], "IronDrive Desktop on work-pc");
    assert_eq!(v["device"]["created_via"], "login");
    assert_eq!(v["device"]["state"], "active");
    assert_eq!(v["device"]["current"], true);
    assert!(v["device"]["last_used_at"].as_str().unwrap().ends_with('Z'));

    assert_eq!(list_files(&client, token).await.0, Status::Ok);

    // Listed for the owner, marked as current only for the device itself.
    let from_device = devices(&client, token).await;
    assert_eq!(from_device.len(), 1);
    assert_eq!(from_device[0]["current"], true);
    let from_session = devices(&client, &session).await;
    assert_eq!(from_session[0]["current"], false);
    assert_eq!(from_session[0]["id"], v["device"]["id"]);
    assert!(from_session[0].get("token_hash").is_none());

    // Wrong password or a bad name: no device.
    let r = client
        .post("/api/v1/auth/login")
        .header(rocket::http::ContentType::JSON)
        .body(json!({ "username": "alice", "password": "wrong", "device_name": "x" }).to_string())
        .dispatch()
        .await;
    assert_eq!(r.status(), Status::Unauthorized);
    assert_eq!(
        device_login(&client, "alice", " ").await.0,
        Status::UnprocessableEntity
    );
    assert_eq!(devices(&client, &session).await.len(), 1);
}

#[tokio::test]
async fn devices_are_made_renamed_and_revoked_by_their_owner() {
    let tmp = tempfile::tempdir().unwrap();
    let client = test_client(&tmp).await;
    let alice = create_ready_user(&client, "alice", "alice@example.com", PASSWORD).await;
    let bob = create_ready_user(&client, "bob", "bob@example.com", PASSWORD).await;

    let (s, v) = call(
        &client,
        &alice,
        "POST",
        "/api/v1/devices",
        Some(json!({ "name": "Phone", "password": "not it" })),
    )
    .await;
    assert_eq!(s, Status::Forbidden, "{v}");
    assert_eq!(v["error"]["code"], "bad_passphrase");
    let (s, v) = call(
        &client,
        &alice,
        "POST",
        "/api/v1/devices",
        Some(json!({ "name": "Phone", "password": PASSWORD })),
    )
    .await;
    assert_eq!(s, Status::Ok, "{v}");
    let phone = v["token"].as_str().unwrap().to_string();
    let id = v["device"]["id"].as_str().unwrap().to_string();
    assert_eq!(v["device"]["created_via"], "settings");
    assert_eq!(list_files(&client, &phone).await.0, Status::Ok);

    // A device token can't make more devices.
    let (s, _) = call(
        &client,
        &phone,
        "POST",
        "/api/v1/devices",
        Some(json!({ "name": "Another", "password": PASSWORD })),
    )
    .await;
    assert_eq!(s, Status::Forbidden);

    let (s, v) = call(
        &client,
        &alice,
        "PUT",
        &format!("/api/v1/devices/{id}"),
        Some(json!({ "name": "Old phone" })),
    )
    .await;
    assert_eq!(s, Status::Ok, "{v}");
    assert_eq!(v["name"], "Old phone");

    // Someone else's device is not found, whatever they try.
    for (method, body) in [("PUT", Some(json!({ "name": "mine" }))), ("DELETE", None)] {
        let (s, _) = call(
            &client,
            &bob,
            method,
            &format!("/api/v1/devices/{id}"),
            body,
        )
        .await;
        assert_eq!(s, Status::NotFound, "{method}");
    }
    assert_eq!(list_files(&client, &phone).await.0, Status::Ok);
    assert!(devices(&client, &bob).await.is_empty());

    let (s, v) = call(
        &client,
        &alice,
        "DELETE",
        &format!("/api/v1/devices/{id}"),
        None,
    )
    .await;
    assert_eq!(s, Status::Ok, "{v}");
    let (s, v) = list_files(&client, &phone).await;
    assert_eq!(s, Status::Unauthorized);
    assert_eq!(v["error"]["code"], "token_revoked", "{v}");
    assert!(devices(&client, &alice).await.is_empty());

    // A made-up device token is just unauthorized.
    let fake = format!("idv1_{}", "A".repeat(43));
    let (s, v) = list_files(&client, &fake).await;
    assert_eq!(s, Status::Unauthorized);
    assert_eq!(v["error"]["code"], "unauthorized");
}

#[tokio::test]
async fn logging_out_on_a_device_revokes_only_that_device() {
    let tmp = tempfile::tempdir().unwrap();
    let client = test_client(&tmp).await;
    let session = create_ready_user(&client, "alice", "alice@example.com", PASSWORD).await;
    let laptop = device_token(&client, "alice", "Laptop").await;
    let desktop = device_token(&client, "alice", "Desktop").await;

    let (s, v) = call(&client, &laptop, "POST", "/api/v1/auth/logout", None).await;
    assert_eq!(s, Status::Ok, "{v}");
    let (s, v) = list_files(&client, &laptop).await;
    assert_eq!(
        (s, v["error"]["code"].clone()),
        (Status::Unauthorized, json!("token_revoked"))
    );
    assert_eq!(list_files(&client, &desktop).await.0, Status::Ok);
    assert_eq!(list_files(&client, &session).await.0, Status::Ok);
    let left = devices(&client, &session).await;
    assert_eq!(left.len(), 1);
    assert_eq!(left[0]["name"], "Desktop");
}

#[tokio::test]
async fn a_password_reset_revokes_every_device() {
    let tmp = tempfile::tempdir().unwrap();
    let client = test_client(&tmp).await;
    let admin = create_ready_user(&client, "admin", "admin@example.com", PASSWORD).await;
    create_ready_user(&client, "bob", "bob@example.com", PASSWORD).await;
    let phone = device_token(&client, "bob", "Phone").await;
    let laptop = device_token(&client, "bob", "Laptop").await;

    let pool = client.rocket().state::<DbPool>().unwrap();
    let (bob_id,): (String,) = sqlx::query_as("SELECT id FROM users WHERE username = 'bob'")
        .fetch_one(pool)
        .await
        .unwrap();
    let (s, v) = call(
        &client,
        &admin,
        "POST",
        &format!("/api/v1/admin/users/{bob_id}/reset"),
        Some(json!({ "reason": "forgot it" })),
    )
    .await;
    assert_eq!(s, Status::Ok, "{v}");
    let code = v["code"].as_str().unwrap().to_string();
    let r = client
        .post("/api/v1/auth/reset")
        .header(rocket::http::ContentType::JSON)
        .body(
            json!({ "username": "bob", "code": code, "new_password": "bob's new password!" })
                .to_string(),
        )
        .dispatch()
        .await;
    assert_eq!(r.status(), Status::Ok);

    for token in [&phone, &laptop] {
        let (s, v) = list_files(&client, token).await;
        assert_eq!(s, Status::Unauthorized);
        assert_eq!(v["error"]["code"], "token_revoked");
    }
    let (left,): (i64,) = sqlx::query_as("SELECT COUNT(*) FROM devices WHERE user_id = ?")
        .bind(&bob_id)
        .fetch_one(pool)
        .await
        .unwrap();
    assert_eq!(left, 0);
}

#[tokio::test]
async fn a_device_in_use_keeps_a_password_account_unlocked() {
    let tmp = tempfile::tempdir().unwrap();
    let client = test_client(&tmp).await;
    let session = create_ready_user(&client, "alice", "alice@example.com", PASSWORD).await;
    let (s, v) = call(
        &client,
        &session,
        "PUT",
        "/api/v1/auth/encryption",
        Some(json!({ "current_password": PASSWORD, "tier": "failsafe_user" })),
    )
    .await;
    assert_eq!(s, Status::Ok, "{v}");
    let desktop = device_token(&client, "alice", "Desktop").await;
    let (s, v) = raw(
        &client,
        &desktop,
        "POST",
        "/api/v1/library/upload?path=a.txt",
        "secret",
    )
    .await;
    assert_eq!(s, Status::Ok, "{v}");
    // Reading a file needs the key (a listing doesn't).
    let read = |token: String| {
        let client = &client;
        async move {
            client
                .get("/api/v1/library/download?path=a.txt")
                .header(auth_header(&token))
                .dispatch()
                .await
                .status()
        }
    };

    // All sessions gone: the device still counts, so the keys stay.
    let pool = client.rocket().state::<DbPool>().unwrap();
    let unlock = client.rocket().state::<UnlockState>().unwrap();
    sqlx::query("DELETE FROM sessions")
        .execute(pool)
        .await
        .unwrap();
    key_service::lock_users_without_sessions(pool, unlock)
        .await
        .unwrap();
    assert_eq!(read(desktop.clone()).await, Status::Ok);

    // Not used for longer than the window: locked like an expired session.
    sqlx::query("UPDATE devices SET last_used_at = '2000-01-01T00:00:00Z'")
        .execute(pool)
        .await
        .unwrap();
    key_service::lock_users_without_sessions(pool, unlock)
        .await
        .unwrap();
    assert_eq!(read(desktop.clone()).await, Status::Locked);
}
