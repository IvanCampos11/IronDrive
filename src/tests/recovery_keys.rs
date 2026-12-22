//! Recovery keys: an optional extra wrap of an account's private key or a
//! password space's data key. Round trip, wrong keys, replacing and revoking,
//! the atomic rewrap, and accounts that never set one up.

use rocket::http::{ContentType, Header, Status};
use rocket::local::asynchronous::Client;
use rocket::serde::json::serde_json::{self, json, Value};

use super::group_spaces::{call, download, upload, user};
use super::page_routes::page_test_client;
use crate::db::DbPool;
use crate::errors::AppError;
use crate::models::space::Space;
use crate::services::recovery_keys::{self, RecoveryKey};
use crate::services::unlock_state::UnlockState;

fn pool(client: &Client) -> &DbPool {
    client.rocket().state::<DbPool>().unwrap()
}

async fn login(client: &Client, name: &str, password: &str) -> (Status, String) {
    let r = client
        .post("/api/v1/auth/login")
        .header(ContentType::JSON)
        .body(json!({ "username": name, "password": password }).to_string())
        .dispatch()
        .await;
    let status = r.status();
    let v: Value =
        serde_json::from_str(&r.into_string().await.unwrap_or_default()).unwrap_or(Value::Null);
    (status, v["token"].as_str().unwrap_or_default().to_string())
}

async fn put(client: &Client, token: &str, path: &str, body: &str) {
    let r = client
        .post(format!("/api/v1/library/upload?path={path}"))
        .header(Header::new("Authorization", format!("Bearer {token}")))
        .body(body)
        .dispatch()
        .await;
    assert_eq!(r.status(), Status::Ok);
}

async fn get(client: &Client, token: &str, path: &str) -> (Status, String) {
    let r = client
        .get(format!("/api/v1/library/download?path={path}"))
        .header(Header::new("Authorization", format!("Bearer {token}")))
        .dispatch()
        .await;
    (r.status(), r.into_string().await.unwrap_or_default())
}

async fn create_key(client: &Client, token: &str, password: &str) -> String {
    let (s, v) = call(
        client,
        "POST",
        "/api/v1/auth/recovery-key",
        token,
        Some(json!({ "password": password })),
    )
    .await;
    assert_eq!(s, Status::Ok, "{v}");
    v["recovery_key"].as_str().unwrap().to_string()
}

async fn recover(client: &Client, body: Value) -> (Status, Value) {
    let r = client
        .post("/api/v1/auth/recover")
        .header(ContentType::JSON)
        .body(body.to_string())
        .dispatch()
        .await;
    let s = r.status();
    (
        s,
        serde_json::from_str(&r.into_string().await.unwrap_or_default()).unwrap_or(Value::Null),
    )
}

/// Passwords made at run time, so no credential is written in the code.
fn fresh_pw(tag: &str) -> String {
    format!("{tag}-{}", uuid::Uuid::new_v4().simple())
}

/// The login password `group_spaces::user` gives an account.
fn login_pw(name: &str) -> String {
    format!("{name}-login-password-123")
}

fn code(v: &Value) -> &str {
    v["error"]["code"].as_str().unwrap_or_default()
}

/// A well-formed key that isn't anyone's.
fn stranger_key() -> String {
    RecoveryKey::generate().to_display().to_string()
}

async fn key_row(client: &Client, user: &str) -> (Vec<u8>, Vec<u8>, Option<Vec<u8>>, String) {
    sqlx::query_as(
        "SELECT k.public_key, k.wrapped_private_key, k.kdf_salt, u.password_hash
         FROM user_keys k JOIN users u ON u.id = k.user_id WHERE u.username = ?",
    )
    .bind(user)
    .fetch_one(pool(client))
    .await
    .unwrap()
}

#[tokio::test]
async fn a_forgotten_password_is_reset_with_the_recovery_key_and_files_stay() {
    let tmp = tempfile::tempdir().unwrap();
    let client = page_test_client(&tmp).await;
    let alice = user(&client, "alice", "pure_user").await;
    let old_password = login_pw("alice");
    let new_password = fresh_pw("new");
    put(&client, &alice, "secret.txt", "only alice can read this").await;

    let (s, v) = call(&client, "GET", "/api/v1/auth/recovery-key", &alice, None).await;
    assert_eq!(s, Status::Ok);
    assert_eq!(
        (v["enabled"].clone(), v["available"].clone()),
        (json!(false), json!(true))
    );

    // Creating needs the login password.
    let (s, v) = call(
        &client,
        "POST",
        "/api/v1/auth/recovery-key",
        &alice,
        Some(json!({ "password": "not-my-password" })),
    )
    .await;
    assert_eq!(code(&v), "bad_passphrase", "{s}");
    let key = create_key(&client, &alice, &old_password).await;
    assert_eq!(key.len(), 59);
    assert_eq!(key.split('-').count(), 12);
    let (_, v) = call(&client, "GET", "/api/v1/auth/recovery-key", &alice, None).await;
    assert_eq!(v["enabled"], true);

    // The server keeps a wrap, never the key.
    let stored: Vec<u8> = sqlx::query_scalar("SELECT wrapped_key FROM recovery_keys")
        .fetch_one(pool(&client))
        .await
        .unwrap();
    let parsed = RecoveryKey::parse(&key).unwrap();
    assert!(!stored
        .windows(parsed.secret().len())
        .any(|w| w == parsed.secret()));

    // Checking: right key, a stranger's key, a typo.
    let check = |k: String| {
        let client = &client;
        let alice = alice.clone();
        async move {
            call(
                client,
                "POST",
                "/api/v1/auth/recovery-key/check",
                &alice,
                Some(json!({ "recovery_key": k })),
            )
            .await
        }
    };
    assert_eq!(
        check(key.to_lowercase().replace('-', " ")).await.0,
        Status::Ok
    );
    assert_eq!(code(&check(stranger_key()).await.1), "bad_passphrase");
    let mut typo = key.clone().into_bytes();
    typo[0] = if typo[0] == b'A' { b'B' } else { b'A' };
    assert_eq!(
        code(&check(String::from_utf8(typo).unwrap()).await.1),
        "validation"
    );

    // Signed out, with the wrong key or an unknown user: the same answer.
    let before = key_row(&client, "alice").await;
    for body in [
        json!({ "username": "alice", "recovery_key": stranger_key(), "new_password": new_password }),
        json!({ "username": "nobody", "recovery_key": key, "new_password": new_password }),
    ] {
        let (s, v) = recover(&client, body).await;
        assert_eq!((s, code(&v)), (Status::Forbidden, "bad_passphrase"), "{v}");
    }
    assert_eq!(key_row(&client, "alice").await, before, "nothing changed");

    let (s, v) = recover(
        &client,
        json!({ "username": "alice", "recovery_key": key, "new_password": new_password }),
    )
    .await;
    assert_eq!(s, Status::Ok, "{v}");

    // Same key pair, new wraps; signed out everywhere.
    let after = key_row(&client, "alice").await;
    assert_eq!(after.0, before.0, "public key unchanged");
    assert_ne!(after.1, before.1);
    assert_ne!(after.3, before.3);
    let (s, _) = call(&client, "GET", "/api/v1/auth/recovery-key", &alice, None).await;
    assert_eq!(s, Status::Unauthorized);
    assert_eq!(
        login(&client, "alice", &old_password).await.0,
        Status::Unauthorized
    );

    // The new password unlocks the same files.
    let (s, alice) = login(&client, "alice", &new_password).await;
    assert_eq!(s, Status::Ok);
    assert_eq!(
        get(&client, &alice, "secret.txt").await,
        (Status::Ok, "only alice can read this".to_string())
    );

    // She's told, and the key still works.
    let (_, notices) = call(
        &client,
        "GET",
        "/api/v1/users/me/security-notices",
        &alice,
        None,
    )
    .await;
    assert_eq!(notices[0]["target_type"], "recovery_key", "{notices}");
    assert_eq!(check(key.clone()).await.0, Status::Unauthorized); // old token
    let (s, _) = call(
        &client,
        "POST",
        "/api/v1/auth/recovery-key/check",
        &alice,
        Some(json!({ "recovery_key": key })),
    )
    .await;
    assert_eq!(s, Status::Ok);
}

#[tokio::test]
async fn a_new_key_replaces_the_old_one_and_revoking_removes_it() {
    let tmp = tempfile::tempdir().unwrap();
    let client = page_test_client(&tmp).await;
    let alice = user(&client, "alice", "failsafe_user").await;
    let pw = login_pw("alice");
    let first = create_key(&client, &alice, &pw).await;
    let second = create_key(&client, &alice, &pw).await;
    assert_ne!(first, second);

    let check = |k: &str| {
        call(
            &client,
            "POST",
            "/api/v1/auth/recovery-key/check",
            &alice,
            Some(json!({ "recovery_key": k })),
        )
    };
    assert_eq!(code(&check(&first).await.1), "bad_passphrase");
    assert_eq!(check(&second).await.0, Status::Ok);

    let (_, v) = call(
        &client,
        "POST",
        "/api/v1/auth/recovery-key/revoke",
        &alice,
        Some(json!({ "password": "wrong-password" })),
    )
    .await;
    assert_eq!(code(&v), "bad_passphrase");
    let (s, _) = call(
        &client,
        "POST",
        "/api/v1/auth/recovery-key/revoke",
        &alice,
        Some(json!({ "password": pw })),
    )
    .await;
    assert_eq!(s, Status::Ok);
    let (_, v) = call(&client, "GET", "/api/v1/auth/recovery-key", &alice, None).await;
    assert_eq!(v["enabled"], false);
    let (s, v) = recover(
        &client,
        json!({ "username": "alice", "recovery_key": second, "new_password": fresh_pw("new") }),
    )
    .await;
    assert_eq!((s, code(&v)), (Status::Forbidden, "bad_passphrase"));
    assert_eq!(login(&client, "alice", &pw).await.0, Status::Ok);
}

#[tokio::test]
async fn accounts_without_a_recovery_key_are_unaffected() {
    let tmp = tempfile::tempdir().unwrap();
    let client = page_test_client(&tmp).await;
    let bob = user(&client, "bob", "server").await;
    let _carol = user(&client, "carol", "pure_user").await;

    // Standard protection has nothing to recover.
    let (_, v) = call(&client, "GET", "/api/v1/auth/recovery-key", &bob, None).await;
    assert_eq!(
        (v["enabled"].clone(), v["available"].clone()),
        (json!(false), json!(false))
    );
    let (s, v) = call(
        &client,
        "POST",
        "/api/v1/auth/recovery-key",
        &bob,
        Some(json!({ "password": login_pw("bob") })),
    )
    .await;
    assert_eq!((s, code(&v)), (Status::UnprocessableEntity, "validation"));

    let carol_before = key_row(&client, "carol").await;
    let bob_before = key_row(&client, "bob").await;
    for name in ["bob", "carol"] {
        let (s, v) = recover(
            &client,
            json!({ "username": name, "recovery_key": stranger_key(), "new_password": fresh_pw("new") }),
        )
        .await;
        assert_eq!(
            (s, code(&v)),
            (Status::Forbidden, "bad_passphrase"),
            "{name}"
        );
    }
    assert_eq!(key_row(&client, "carol").await, carol_before);
    assert_eq!(key_row(&client, "bob").await, bob_before);
    assert_eq!(
        login(&client, "carol", &login_pw("carol")).await.0,
        Status::Ok
    );
    let (n,): (i64,) = sqlx::query_as("SELECT COUNT(*) FROM recovery_keys")
        .fetch_one(pool(&client))
        .await
        .unwrap();
    assert_eq!(n, 0);
}

#[tokio::test]
async fn two_password_accounts_choose_a_new_encryption_password() {
    let tmp = tempfile::tempdir().unwrap();
    let client = page_test_client(&tmp).await;
    let pw = login_pw("dana");
    let old_enc = fresh_pw("enc");
    let new_login = fresh_pw("login");
    let new_enc = fresh_pw("enc");
    let r = client
        .post("/api/v1/auth/register")
        .header(ContentType::JSON)
        .body(
            json!({ "username": "dana", "email": "dana@example.com", "password": pw }).to_string(),
        )
        .dispatch()
        .await;
    assert_eq!(r.status(), Status::Ok);
    let (_, dana) = login(&client, "dana", &pw).await;
    let (s, v) = call(
        &client,
        "POST",
        "/api/v1/auth/setup-library",
        &dana,
        Some(json!({ "tier": "pure_user", "password_mode": "separate",
                     "password": pw, "encryption_password": old_enc })),
    )
    .await;
    assert_eq!(s, Status::Ok, "{v}");
    put(&client, &dana, "notes.txt", "dana's notes").await;
    let key = create_key(&client, &dana, &pw).await;
    let before = key_row(&client, "dana").await;

    // A new encryption password is required, and must differ.
    for body in [
        json!({ "username": "dana", "recovery_key": key, "new_password": new_login }),
        json!({ "username": "dana", "recovery_key": key, "new_password": new_login,
                "new_encryption_password": new_login }),
    ] {
        let (s, v) = recover(&client, body).await;
        assert_eq!(
            (s, code(&v)),
            (Status::UnprocessableEntity, "validation"),
            "{v}"
        );
    }
    assert_eq!(
        key_row(&client, "dana").await,
        before,
        "a refused recovery changes nothing"
    );

    let (s, v) = recover(
        &client,
        json!({ "username": "dana", "recovery_key": key, "new_password": new_login,
                "new_encryption_password": new_enc }),
    )
    .await;
    assert_eq!(s, Status::Ok, "{v}");
    let (s, dana) = login(&client, "dana", &new_login).await;
    assert_eq!(s, Status::Ok);
    let (s, v) = call(
        &client,
        "POST",
        "/api/v1/auth/unlock",
        &dana,
        Some(json!({ "password": old_enc })),
    )
    .await;
    assert_eq!(code(&v), "bad_passphrase", "{s}");
    let (s, v) = call(
        &client,
        "POST",
        "/api/v1/auth/unlock",
        &dana,
        Some(json!({ "password": new_enc })),
    )
    .await;
    assert_eq!(s, Status::Ok, "{v}");
    assert_eq!(
        get(&client, &dana, "notes.txt").await,
        (Status::Ok, "dana's notes".to_string())
    );
}

async fn password_space(client: &Client, owner: &str, password: &str) -> String {
    let (s, v) = call(
        client,
        "POST",
        "/api/v1/spaces",
        owner,
        Some(json!({ "name": "Vault", "password": password })),
    )
    .await;
    assert_eq!(s, Status::Ok, "{v}");
    v["id"].as_str().unwrap().to_string()
}

async fn unlock_space(client: &Client, token: &str, space: &str, password: &str) -> Status {
    call(
        client,
        "POST",
        &format!("/api/v1/spaces/{space}/unlock"),
        token,
        Some(json!({ "password": password })),
    )
    .await
    .0
}

#[tokio::test]
async fn a_password_space_can_get_a_new_password_with_its_recovery_key() {
    let pw1 = fresh_pw("space");
    let pw2 = fresh_pw("space");
    let tmp = tempfile::tempdir().unwrap();
    let client = page_test_client(&tmp).await;
    let alice = user(&client, "alice", "server").await;
    let bob = user(&client, "bob", "server").await;
    let space = password_space(&client, &alice, &pw1).await;
    let (s, _) = call(
        &client,
        "POST",
        &format!("/api/v1/spaces/{space}/access/user"),
        &alice,
        Some(json!({ "username": "bob", "permission": "write" })),
    )
    .await;
    assert_eq!(s, Status::Ok);
    assert_eq!(
        upload(&client, &alice, &space, "plan.txt", "the plan").await,
        Status::Ok
    );

    let (s, v) = call(
        &client,
        "POST",
        &format!("/api/v1/spaces/{space}/recovery-key"),
        &alice,
        None,
    )
    .await;
    assert_eq!(s, Status::Ok, "{v}");
    let key = v["recovery_key"].as_str().unwrap().to_string();

    // Everyone forgets the password.
    let (s, _) = call(
        &client,
        "POST",
        &format!("/api/v1/spaces/{space}/lock"),
        &alice,
        None,
    )
    .await;
    assert_eq!(s, Status::Ok);
    let recover_space = |token: String, k: String| {
        let client = &client;
        let space = space.clone();
        let pw2 = pw2.clone();
        async move {
            call(
                client,
                "POST",
                &format!("/api/v1/spaces/{space}/recover"),
                &token,
                Some(json!({ "recovery_key": k, "new_password": pw2 })),
            )
            .await
        }
    };
    // Members who aren't admins can't; a wrong key doesn't.
    assert_eq!(
        recover_space(bob.clone(), key.clone()).await.0,
        Status::Forbidden
    );
    assert_eq!(
        code(&recover_space(alice.clone(), stranger_key()).await.1),
        "bad_passphrase"
    );
    let (s, v) = recover_space(alice.clone(), key.clone()).await;
    assert_eq!(s, Status::Ok, "{v}");

    // Alice is back in; Bob needs the new password; the files are intact.
    assert_eq!(
        download(&client, &alice, &space, "plan.txt").await,
        (Status::Ok, "the plan".to_string())
    );
    assert_eq!(
        download(&client, &bob, &space, "plan.txt").await.0,
        Status::Locked
    );
    assert_ne!(unlock_space(&client, &bob, &space, &pw1).await, Status::Ok);
    assert_eq!(unlock_space(&client, &bob, &space, &pw2).await, Status::Ok);
    assert_eq!(
        download(&client, &bob, &space, "plan.txt").await,
        (Status::Ok, "the plan".to_string())
    );

    // Revoked: nothing to recover with any more.
    let (s, _) = call(
        &client,
        "POST",
        &format!("/api/v1/spaces/{space}/recovery-key/revoke"),
        &alice,
        None,
    )
    .await;
    assert_eq!(s, Status::Ok);
    assert_eq!(
        code(&recover_space(alice.clone(), key.clone()).await.1),
        "recovery_not_available"
    );
}

#[tokio::test]
async fn space_recovery_refuses_a_stale_wrap_and_goes_with_the_space() {
    let pw1 = fresh_pw("space");
    let pw2 = fresh_pw("space");
    let tmp = tempfile::tempdir().unwrap();
    let client = page_test_client(&tmp).await;
    let alice = user(&client, "alice", "server").await;
    let space_id = password_space(&client, &alice, &pw1).await;
    let (_, v) = call(
        &client,
        "POST",
        &format!("/api/v1/spaces/{space_id}/recovery-key"),
        &alice,
        None,
    )
    .await;
    let key = v["recovery_key"].as_str().unwrap().to_string();
    let stale = Space::find_by_id(pool(&client), &space_id)
        .await
        .unwrap()
        .unwrap();

    // The password changes after the recovery read the space row.
    let (s, v) = call(
        &client,
        "PUT",
        &format!("/api/v1/spaces/{space_id}/protection"),
        &alice,
        Some(json!({ "mode": "password", "password": fresh_pw("space") })),
    )
    .await;
    assert_eq!(s, Status::Ok, "{v}");
    let current: Vec<u8> = sqlx::query_scalar("SELECT encrypted_data_key FROM spaces WHERE id = ?")
        .bind(&space_id)
        .fetch_one(pool(&client))
        .await
        .unwrap();

    let unlock = client.rocket().state::<UnlockState>().unwrap();
    let alice_id: String = sqlx::query_scalar("SELECT id FROM users WHERE username = 'alice'")
        .fetch_one(pool(&client))
        .await
        .unwrap();
    let err = recovery_keys::recover_space(pool(&client), unlock, &stale, &alice_id, &key, &pw2)
        .await
        .unwrap_err();
    assert!(matches!(err, AppError::Conflict(_)), "{err:?}");
    let after: Vec<u8> = sqlx::query_scalar("SELECT encrypted_data_key FROM spaces WHERE id = ?")
        .bind(&space_id)
        .fetch_one(pool(&client))
        .await
        .unwrap();
    assert_eq!(after, current, "the newer password wins");

    // The recovery key still opens the (unchanged) data key with fresh data.
    let fresh = Space::find_by_id(pool(&client), &space_id)
        .await
        .unwrap()
        .unwrap();
    recovery_keys::recover_space(pool(&client), unlock, &fresh, &alice_id, &key, &pw2)
        .await
        .unwrap();

    sqlx::query("DELETE FROM spaces WHERE id = ?")
        .bind(&space_id)
        .execute(pool(&client))
        .await
        .unwrap();
    let (n,): (i64,) = sqlx::query_as("SELECT COUNT(*) FROM recovery_keys")
        .fetch_one(pool(&client))
        .await
        .unwrap();
    assert_eq!(n, 0, "the trigger removes the wrap with the space");
}

#[tokio::test]
async fn the_pages_offer_create_show_once_and_recover() {
    use super::page_routes::get_csrf_token;

    let pw1 = fresh_pw("space");
    let tmp = tempfile::tempdir().unwrap();
    let client = page_test_client(&tmp).await;
    // Erin is on Maximum protection and signs in through the browser.
    let pw = fresh_pw("erin");
    let r = client
        .post("/api/v1/auth/register")
        .header(ContentType::JSON)
        .body(
            json!({ "username": "erin", "email": "erin@example.com", "password": pw }).to_string(),
        )
        .dispatch()
        .await;
    assert_eq!(r.status(), Status::Ok);
    let (_, token) = login(&client, "erin", &pw).await;
    let (s, v) = call(
        &client,
        "POST",
        "/api/v1/auth/setup-library",
        &token,
        Some(json!({ "tier": "pure_user", "password_mode": "single", "password": pw })),
    )
    .await;
    assert_eq!(s, Status::Ok, "{v}");
    let csrf = get_csrf_token(&client, "/login").await;
    let r = client
        .post("/login")
        .header(ContentType::Form)
        .body(format!("username=erin&password={pw}&csrf_token={csrf}"))
        .dispatch()
        .await;
    assert_eq!(r.status(), Status::SeeOther);

    let page = |url: &'static str| {
        let client = &client;
        async move {
            client
                .get(url)
                .dispatch()
                .await
                .into_string()
                .await
                .unwrap()
        }
    };
    let settings = page("/settings").await;
    assert!(settings.contains("Recovery key"), "{settings}");
    assert!(settings.contains("Not set up"));

    let r = client
        .post("/settings/recovery-key")
        .header(ContentType::Form)
        .body(format!("csrf_token={csrf}&current_password={pw}"))
        .dispatch()
        .await;
    assert_eq!(r.status(), Status::Ok);
    assert!(r
        .headers()
        .get_one("Cache-Control")
        .is_some_and(|v| v.contains("no-store")));
    let shown = r.into_string().await.unwrap();
    assert!(shown.contains("This is the only time it&#x27;s shown") || shown.contains("only time"));
    assert!(page("/settings").await.contains("Set up"));
    assert!(page("/recover").await.contains("Use your recovery key"));

    // A password space shows its own section, and the recovery form when locked.
    let space = password_space(&client, &token, &pw1).await;
    let r = client
        .post(format!("/spaces/{space}/settings/recovery-key"))
        .header(ContentType::Form)
        .body(format!("csrf_token={csrf}"))
        .dispatch()
        .await;
    assert_eq!(r.status(), Status::Ok);
    let settings = client
        .get(format!("/spaces/{space}/settings"))
        .dispatch()
        .await
        .into_string()
        .await
        .unwrap();
    assert!(settings.contains("Make a new key"), "{settings}");
    let (s, _) = call(
        &client,
        "POST",
        &format!("/api/v1/spaces/{space}/lock"),
        &token,
        None,
    )
    .await;
    assert_eq!(s, Status::Ok);
    let locked = client
        .get(format!("/spaces/{space}"))
        .dispatch()
        .await
        .into_string()
        .await
        .unwrap();
    assert!(locked.contains("Forgot the password?"), "{locked}");
}
