//! Turning on E2EE, client-derived login, prelogin, password changes.

use rocket::http::Status;
use rocket::serde::json::serde_json::{json, Value};

use super::client::{auth_text, b, derive, salt16, unb};
use super::{
    anon, code, e2ee_user, get, password_login, post, server, user, NEW_PASSWORD, PASSWORD,
};

async fn prelogin(client: &rocket::local::asynchronous::Client, name: &str) -> Value {
    let (s, v) = anon(client, "/api/v1/auth/prelogin", json!({ "username": name })).await;
    assert_eq!(s, Status::Ok, "{v}");
    v
}

#[tokio::test]
async fn only_on_with_the_dev_flag() {
    let tmp = tempfile::tempdir().unwrap();
    let off = server(&tmp, false).await;
    let r = off.get("/api/v1/capabilities").dispatch().await;
    let caps: Value =
        rocket::serde::json::serde_json::from_str(&r.into_string().await.unwrap()).unwrap();
    assert!(caps["features"].get("e2ee").is_none(), "{caps}");
    let (s, _) = anon(&off, "/api/v1/auth/prelogin", json!({ "username": "x" })).await;
    assert_eq!(s, Status::NotFound);
    let mut alice = user(&off, "alice").await;
    let (s, _) = get(&off, &alice.token, "/api/v1/e2ee/account").await;
    assert_eq!(s, Status::NotFound);
    let body = alice.setup_json();
    let (s, _) = post(&off, &alice.token, "/api/v1/e2ee/account", body).await;
    assert_eq!(s, Status::NotFound);

    let tmp = tempfile::tempdir().unwrap();
    let on = server(&tmp, true).await;
    let r = on.get("/api/v1/capabilities").dispatch().await;
    let caps: Value =
        rocket::serde::json::serde_json::from_str(&r.into_string().await.unwrap()).unwrap();
    let config = on.rocket().state::<crate::config::AppConfig>().unwrap();
    assert_eq!(
        caps["features"]["e2ee"],
        json!({
            "version": 1, "beta": true, "formats": ["IDE1"], "kems": [25722], "sig_algs": [1],
            "files": {
                "version": 1,
                "chunk_size_bytes": config.chunk_size_bytes,
                "max_bytes": crate::services::e2ee::uploads::max_size(config),
                "staged_hours": 24,
            },
        })
    );
}

#[tokio::test]
async fn setup_then_sign_in_with_the_derived_key() {
    let tmp = tempfile::tempdir().unwrap();
    let client = server(&tmp, true).await;
    let (alice, state) = e2ee_user(&client, "alice").await;

    assert_eq!(state["login"], "client");
    assert_eq!(state["ark_version"], 1);
    assert_eq!(state["key_version"], 1);
    assert_eq!(state["slots"].as_array().unwrap().len(), 2);
    assert_eq!(state["has_recovery_path"], true);
    assert_eq!(state["no_recovery_at"], Value::Null);
    let recovery = &state["recovery_key"];
    assert_eq!(
        recovery["recovery_id"],
        alice.recovery.as_ref().unwrap().recovery_id.to_hyphenated()
    );
    // The server keeps public keys only, and the client can check them.
    let rk = alice.recovery.as_ref().unwrap().keys(&alice.uid);
    assert_eq!(
        unb(&recovery["public_key"]),
        rk.public_keys().kem.to_bytes()
    );
    let (s, log) = get(&client, &alice.token, "/api/v1/e2ee/security-log").await;
    assert_eq!(s, Status::Ok);
    let kinds: Vec<&str> = log["events"]
        .as_array()
        .unwrap()
        .iter()
        .map(|e| e["kind"].as_str().unwrap())
        .collect();
    assert!(kinds.contains(&"e2ee_enabled") && kinds.contains(&"recovery_key_added"));

    // Prelogin gives the real salt; the derived key signs in.
    assert_eq!(
        unb(&prelogin(&client, "alice").await["salt"]),
        alice.kdf_salt
    );
    let (s, v) = alice.login(&client, PASSWORD).await;
    assert_eq!(s, 200, "{v}");
    let token = v["token"].as_str().unwrap();
    let ark = alice.open_with_password(&client, token, PASSWORD).await;
    assert_eq!(ark, alice.ark);

    // Wrong password: a plain 401, like an unknown user.
    let (s, v) = alice.login(&client, NEW_PASSWORD).await;
    assert_eq!((s, code(&v)), (401, "unauthorized"), "{v}");
    // The old login form can't be used any more, right or wrong password.
    for p in [PASSWORD, "wrong password"] {
        let (s, v) = password_login(&client, "alice", p).await;
        assert_eq!(s, Status::Forbidden, "{v}");
        assert_eq!(code(&v), "e2ee_client_required");
    }
    // The auth key is the password as far as the server is concerned.
    let (s, v) = password_login(&client, "alice", &alice.login_secret()).await;
    assert_eq!(s, Status::Ok, "{v}");
    // A device signs in with it too.
    let (s, v) = anon(
        &client,
        "/api/v1/auth/login",
        json!({ "username": "alice", "auth_key": alice.login_secret(), "device_name": "Laptop" }),
    )
    .await;
    assert_eq!(s, Status::Ok, "{v}");
    assert!(v["token"].as_str().unwrap().starts_with("idv1_"));
    // Both fields, or neither, is a bad request.
    let (s, _) = anon(
        &client,
        "/api/v1/auth/login",
        json!({ "username": "alice", "password": PASSWORD, "auth_key": alice.login_secret() }),
    )
    .await;
    assert_eq!(s, Status::BadRequest);

    // Changing the login password the old way is refused.
    let (s, v) = post(
        &client,
        &alice.token,
        "/api/v1/auth/password",
        json!({ "current_password": alice.login_secret(), "new_password": NEW_PASSWORD }),
    )
    .await;
    assert_eq!((s, code(&v)), (Status::Forbidden, "e2ee_client_required"));
}

#[tokio::test]
async fn prelogin_doesnt_tell_which_names_exist() {
    let tmp = tempfile::tempdir().unwrap();
    let client = server(&tmp, true).await;
    let (_alice, _) = e2ee_user(&client, "alice").await;
    user(&client, "bob").await;

    let real = prelogin(&client, "alice").await;
    let unknown = prelogin(&client, "nobody-here").await;
    let plain = prelogin(&client, "bob").await;
    for v in [&real, &unknown, &plain] {
        let mut keys: Vec<&String> = v.as_object().unwrap().keys().collect();
        keys.sort();
        assert_eq!(keys, ["kdf_version", "salt"], "{v}");
        assert_eq!(v["kdf_version"], 1);
        assert_eq!(unb(&v["salt"]).len(), 16);
    }
    // Made-up salts are stable and differ per name.
    assert_eq!(prelogin(&client, "nobody-here").await, unknown);
    assert_eq!(prelogin(&client, "bob").await, plain);
    assert_ne!(unknown["salt"], plain["salt"]);
    assert_ne!(unknown["salt"], real["salt"]);

    // Signing in to a made-up account fails the same way as a wrong key.
    let keys = derive(PASSWORD, &unb(&unknown["salt"]));
    let (s, v) = anon(
        &client,
        "/api/v1/auth/login",
        json!({ "username": "nobody-here", "auth_key": auth_text(&keys) }),
    )
    .await;
    assert_eq!((s, code(&v)), (Status::Unauthorized, "unauthorized"));
    // So does an auth key for an account without client login.
    let keys = derive(PASSWORD, &unb(&plain["salt"]));
    let (s, _) = anon(
        &client,
        "/api/v1/auth/login",
        json!({ "username": "bob", "auth_key": auth_text(&keys) }),
    )
    .await;
    assert_eq!(s, Status::Unauthorized);
}

#[tokio::test]
async fn setup_checks_every_signature_and_rule() {
    let tmp = tempfile::tempdir().unwrap();
    let client = server(&tmp, true).await;
    let mut alice = user(&client, "alice").await;
    let mut bob = user(&client, "bob").await;
    let url = "/api/v1/e2ee/account";

    let expect = |s: Status, v: &Value, status: u16, c: &str| {
        assert_eq!((s.code, code(v)), (status, c), "{v}");
    };
    // A bundle signed for another account.
    let mut body = alice.setup_json();
    body["bundle"] = bob.bundle_json(1);
    let (s, v) = post(&client, &alice.token, url, body).await;
    expect(s, &v, 422, "bad_signature");
    // A slot signed by another key.
    let mut body = alice.setup_json();
    body["password_slot"] = bob.setup_json()["password_slot"].clone();
    let (s, v) = post(&client, &alice.token, url, body).await;
    expect(s, &v, 422, "bad_signature");
    // A slot for another ARK version.
    let mut body = alice.setup_json();
    body["password_slot"]["ark_version"] = json!(2);
    let (s, v) = post(&client, &alice.token, url, body).await;
    expect(s, &v, 409, "conflict");
    // A KEM other than X-Wing.
    let mut body = alice.setup_json();
    body["bundle"]["kem_id"] = json!(32);
    let (s, v) = post(&client, &alice.token, url, body).await;
    expect(s, &v, 422, "unsupported_kem");
    // No recovery path and no "no recovery".
    let mut body = alice.setup_json();
    body["recovery_key"] = Value::Null;
    let (s, v) = post(&client, &alice.token, url, body).await;
    expect(s, &v, 409, "recovery_path_required");
    // Nothing that opens the ARK.
    let mut body = alice.setup_json();
    body["recovery_key"] = Value::Null;
    body["password_slot"] = Value::Null;
    body["no_recovery"] = json!(true);
    let (s, v) = post(&client, &alice.token, url, body).await;
    expect(s, &v, 409, "last_slot");
    // The wrong current password.
    let mut body = alice.setup_json();
    body["password"] = json!("not the password");
    let (s, v) = post(&client, &alice.token, url, body).await;
    expect(s, &v, 403, "bad_passphrase");
    // Client login without an auth key.
    let mut body = bob.setup_json();
    body["auth_key"] = Value::Null;
    let (s, v) = post(&client, &bob.token, url, body).await;
    expect(s, &v, 422, "malformed");

    // None of that changed anything: the password still signs in.
    assert_eq!(
        password_login(&client, "alice", PASSWORD).await.0,
        Status::Ok
    );
    alice.setup(&client).await;
    let body = alice.setup_json();
    let (s, v) = post(&client, &alice.token, url, body).await;
    expect(s, &v, 409, "conflict");
    bob.setup(&client).await;
}

/// The body of a password change from `account`'s current state.
fn change_body(
    account: &mut super::Account,
    new_password: &str,
    sign_out_others: bool,
) -> (Value, [u8; 16]) {
    let salt = salt16();
    let keys = derive(new_password, &salt);
    let old_slot = account.password_slot_id;
    let slot = account.password_slot(&keys.slot_key);
    account.password_slot_id = old_slot;
    let body = json!({
        "password": account.login_secret(),
        "kdf_salt": b(&salt),
        "auth_key": auth_text(&keys),
        "password_slot": slot,
        "expected": {
            "kdf_salt": b(&account.kdf_salt),
            "password_slot_id": old_slot.map(|i| i.to_hyphenated()),
        },
        "sign_out_others": sign_out_others,
    });
    (body, salt)
}

#[tokio::test]
async fn password_change_is_a_compare_and_swap() {
    let tmp = tempfile::tempdir().unwrap();
    let client = server(&tmp, true).await;
    let (mut alice, _) = e2ee_user(&client, "alice").await;
    let (s, other) = alice.login(&client, PASSWORD).await;
    assert_eq!(s, 200);
    let other = other["token"].as_str().unwrap().to_string();

    // Two clients prepare a change from the same state; the first wins.
    let (first, salt) = change_body(&mut alice, NEW_PASSWORD, true);
    let (second, _) = change_body(&mut alice, "a third quite long passphrase 9", false);
    let (s, v) = post(
        &client,
        &alice.token,
        "/api/v1/e2ee/password",
        first.clone(),
    )
    .await;
    assert_eq!(s, Status::Ok, "{v}");
    assert_eq!(v["signed_out"]["sessions"], 1);
    let (s, v) = post(&client, &alice.token, "/api/v1/e2ee/password", second).await;
    assert_eq!((s, code(&v)), (Status::Forbidden, "bad_passphrase"), "{v}");
    alice.kdf_salt = salt;
    alice.password = NEW_PASSWORD.into();
    // A change prepared from the old state, with the right credential and a
    // fresh salt: the state it expects is gone.
    let mut replay = first;
    replay["password"] = json!(alice.login_secret());
    replay["kdf_salt"] = json!(b(&salt16()));
    let (s, v) = post(&client, &alice.token, "/api/v1/e2ee/password", replay).await;
    assert_eq!((s, code(&v)), (Status::Conflict, "conflict"), "{v}");

    // The caller stays signed in, the other session doesn't.
    assert_eq!(
        get(&client, &alice.token, "/api/v1/e2ee/account").await.0,
        Status::Ok
    );
    assert_eq!(
        get(&client, &other, "/api/v1/e2ee/account").await.0,
        Status::Unauthorized
    );
    // The old password neither signs in nor opens the password slot; the
    // new one does both, and the ARK is the same.
    assert_eq!(alice.login(&client, PASSWORD).await.0, 401);
    let (s, v) = alice.login(&client, NEW_PASSWORD).await;
    assert_eq!(s, 200, "{v}");
    let ark = alice
        .open_with_password(&client, v["token"].as_str().unwrap(), NEW_PASSWORD)
        .await;
    assert_eq!(ark, alice.ark);
}

#[tokio::test]
async fn accounts_without_e2ee_are_unaffected() {
    let tmp = tempfile::tempdir().unwrap();
    let client = server(&tmp, true).await;
    let (_alice, _) = e2ee_user(&client, "alice").await;
    let bob = user(&client, "bob").await;

    let (s, v) = password_login(&client, "bob", PASSWORD).await;
    assert_eq!(s, Status::Ok, "{v}");
    let (s, v) = get(&client, &bob.token, "/api/v1/e2ee/account").await;
    assert_eq!((s, code(&v)), (Status::NotFound, "e2ee_not_set_up"));
    let (s, _) = get(
        &client,
        &bob.token,
        &format!("/api/v1/users/{}/keys", bob.user_id),
    )
    .await;
    assert_eq!(s, Status::NotFound);
    // Bob can read Alice's public keys.
    let alice_id: String = sqlx::query_scalar("SELECT id FROM users WHERE username = 'alice'")
        .fetch_one(client.rocket().state::<crate::db::DbPool>().unwrap())
        .await
        .unwrap();
    let (s, keys) = get(
        &client,
        &bob.token,
        &format!("/api/v1/users/{alice_id}/keys"),
    )
    .await;
    assert_eq!(s, Status::Ok, "{keys}");
    assert_eq!(keys["bundles"][0]["kem_id"], 25722);
    assert!(keys["bundles"][0].get("enc_private").is_none());

    // The old password change still works for Bob.
    let (s, v) = post(
        &client,
        &bob.token,
        "/api/v1/auth/password",
        json!({ "current_password": PASSWORD, "new_password": NEW_PASSWORD }),
    )
    .await;
    assert_eq!(s, Status::Ok, "{v}");
    assert_eq!(
        password_login(&client, "bob", NEW_PASSWORD).await.0,
        Status::Ok
    );
}
