//! Recovery key v2, "no recovery", and the slot rules.

use irondrive_crypto::recovery::RecoveryKey;
use irondrive_crypto::slots::{self, SlotRecipient};
use irondrive_crypto::Id;
use rocket::http::Status;
use rocket::local::asynchronous::Client;
use rocket::serde::json::serde_json::{json, Value};

use super::client::{auth_text, b, derive, salt16, unb};
use super::{
    anon, code, delete, e2ee_user, get, post, server, user, Account, NEW_PASSWORD, PASSWORD,
};

async fn start(client: &Client, name: &str) -> Value {
    let (s, v) = anon(
        client,
        "/api/v1/e2ee/recover/start",
        json!({ "username": name }),
    )
    .await;
    assert_eq!(s, Status::Ok, "{v}");
    v
}

/// Steps 1 and 2 with `key`: the ARK the recovery slot opens to.
async fn open(client: &Client, alice: &Account, key: &RecoveryKey) -> (Status, Value) {
    let ch = start(client, &alice.username).await;
    let keys = key
        .derive(
            &Id::parse(ch["user_id"].as_str().unwrap()).unwrap(),
            &unb(&ch["salt"]),
        )
        .unwrap();
    let body = json!({
        "challenge_id": ch["challenge_id"],
        "signature": alice.sign_challenge(&keys, &ch),
    });
    let (s, v) = anon(client, "/api/v1/e2ee/recover/open", body).await;
    (s, json!({ "challenge": ch, "opened": v }))
}

#[tokio::test]
async fn recovery_key_round_trip() {
    let tmp = tempfile::tempdir().unwrap();
    let client = server(&tmp, true).await;
    let (mut alice, _) = e2ee_user(&client, "alice").await;
    let (s, device) = anon(
        &client,
        "/api/v1/auth/login",
        json!({ "username": "alice", "auth_key": alice.login_secret(), "device_name": "Laptop" }),
    )
    .await;
    assert_eq!(s, Status::Ok);
    let device = device["token"].as_str().unwrap().to_string();

    // Signed out, with only the recovery key.
    let recovery = alice.recovery.take().unwrap();
    let (s, v) = open(&client, &alice, &recovery.key).await;
    assert_eq!(s, Status::Ok, "{v}");
    let opened = &v["opened"];
    assert_eq!(opened["login"], "client");
    let slot = &opened["slot"];
    assert_eq!(slot["kind"], 3);
    assert_eq!(slot["recipient_id"], recovery.recovery_id.to_hyphenated());
    let keys = recovery.keys(&alice.uid);
    let ark = slots::open_slot(
        &keys.kem,
        &SlotRecipient::Recovery {
            recovery_id: recovery.recovery_id,
        },
        &alice.uid,
        1,
        &unb(&slot["sealed_ark"]),
    )
    .unwrap();
    assert_eq!(ark, alice.ark);
    alice.check_private_keys(&ark, opened);

    // A new password, a new verifier and a new password slot.
    let salt = salt16();
    let pk = derive(NEW_PASSWORD, &salt);
    let new_slot = alice.password_slot(&pk.slot_key);
    let body = json!({
        "challenge_id": v["challenge"]["challenge_id"],
        "kdf_salt": b(&salt),
        "auth_key": auth_text(&pk),
        "password_slot": new_slot,
    });
    let (s, done) = anon(&client, "/api/v1/e2ee/recover/finish", body.clone()).await;
    assert_eq!(s, Status::Ok, "{done}");
    assert_eq!(done["signed_out"]["sessions"], 1);
    assert_eq!(done["signed_out"]["devices"], 1);
    // The challenge was used up.
    let (s, _) = anon(&client, "/api/v1/e2ee/recover/finish", body).await;
    assert_eq!(s, Status::Forbidden);

    // Signed out everywhere; the old password is gone, the new one works.
    assert_eq!(
        get(&client, &alice.token, "/api/v1/e2ee/account").await.0,
        Status::Unauthorized
    );
    assert_eq!(
        get(&client, &device, "/api/v1/e2ee/account").await.0,
        Status::Unauthorized
    );
    assert_eq!(alice.login(&client, PASSWORD).await.0, 401);
    let (s, v) = alice.login(&client, NEW_PASSWORD).await;
    assert_eq!(s, 200, "{v}");
    let token = v["token"].as_str().unwrap().to_string();
    let ark = alice
        .open_with_password(&client, &token, NEW_PASSWORD)
        .await;
    assert_eq!(ark, alice.ark);
    let (_, state) = get(&client, &token, "/api/v1/e2ee/account").await;
    assert_eq!(state["slots"].as_array().unwrap().len(), 2, "{state}");
    assert!(state["recovery_key"]["last_used_at"].is_string());

    // A security notice, like the #118 recovery's, and a log entry.
    let (_, notices) = get(&client, &token, "/api/v1/users/me/security-notices").await;
    assert_eq!(notices[0]["target_type"], "recovery_key", "{notices}");
    let (_, log) = get(&client, &token, "/api/v1/e2ee/security-log").await;
    assert_eq!(log["events"][0]["kind"], "recovered_with_recovery_key");

    // The recovery key keeps working afterwards.
    let (s, _) = open(&client, &alice, &recovery.key).await;
    assert_eq!(s, Status::Ok);
}

#[tokio::test]
async fn wrong_keys_and_unknown_names_get_nothing() {
    let tmp = tempfile::tempdir().unwrap();
    let client = server(&tmp, true).await;
    let (alice, _) = e2ee_user(&client, "alice").await;
    let bob = user(&client, "bob").await;

    // Another recovery key signs the right challenge: refused.
    let (s, v) = open(&client, &alice, &RecoveryKey::generate().unwrap()).await;
    assert_eq!(
        (s, code(&v["opened"])),
        (Status::Forbidden, "bad_passphrase")
    );
    // Garbage instead of a signature.
    let ch = start(&client, "alice").await;
    let (s, _) = anon(
        &client,
        "/api/v1/e2ee/recover/open",
        json!({ "challenge_id": ch["challenge_id"], "signature": b(&[1; 65]) }),
    )
    .await;
    assert_eq!(s, Status::Forbidden);
    // Finishing without opening first.
    let pk = derive(PASSWORD, &salt16());
    let (s, _) = anon(
        &client,
        "/api/v1/e2ee/recover/finish",
        json!({ "challenge_id": ch["challenge_id"], "kdf_salt": b(&salt16()), "auth_key": auth_text(&pk) }),
    )
    .await;
    assert_eq!(s, Status::Forbidden);

    // Unknown names and accounts without a recovery key get answers of the
    // same shape, stable for the IDs and salt, and can't go further.
    let shape = |v: &Value| {
        let mut keys: Vec<String> = v.as_object().unwrap().keys().cloned().collect();
        keys.sort();
        keys
    };
    // (Ten recovery requests per address and window: this test stays under.)
    let unknown = start(&client, "nobody-here").await;
    let again = start(&client, "nobody-here").await;
    let plain = start(&client, "bob").await;
    for v in [&unknown, &plain] {
        assert_eq!(shape(v), shape(&ch));
        assert_eq!(unb(&v["salt"]).len(), 16);
        assert_eq!(unb(&v["challenge"]).len(), 32);
        assert!(Id::parse(v["user_id"].as_str().unwrap()).is_ok());
        assert!(Id::parse(v["recovery_id"].as_str().unwrap()).is_ok());
    }
    assert_eq!(unknown["user_id"], again["user_id"]);
    assert_eq!(unknown["recovery_id"], again["recovery_id"]);
    assert_eq!(unknown["salt"], again["salt"]);
    assert_ne!(unknown["challenge"], again["challenge"]);
    assert_ne!(unknown["salt"], plain["salt"]);
    assert_ne!(plain["user_id"], json!(bob.user_id));
    let (s, _) = anon(
        &client,
        "/api/v1/e2ee/recover/open",
        json!({ "challenge_id": unknown["challenge_id"], "signature": b(&[1; 65]) }),
    )
    .await;
    assert_eq!(s, Status::Forbidden);
}

#[tokio::test]
async fn recovery_is_rate_limited() {
    let tmp = tempfile::tempdir().unwrap();
    let client = server(&tmp, true).await;
    for _ in 0..10 {
        start(&client, "someone").await;
    }
    let (s, v) = anon(
        &client,
        "/api/v1/e2ee/recover/start",
        json!({ "username": "someone" }),
    )
    .await;
    assert_eq!((s, code(&v)), (Status::TooManyRequests, "rate_limited"));
    // Shared with the #118 recovery.
    let (s, _) = anon(
        &client,
        "/api/v1/auth/recover",
        json!({ "username": "someone", "recovery_key": "x", "new_password": NEW_PASSWORD }),
    )
    .await;
    assert_eq!(s, Status::TooManyRequests);
}

#[tokio::test]
async fn no_recovery_is_an_explicit_choice() {
    let tmp = tempfile::tempdir().unwrap();
    let client = server(&tmp, true).await;
    let mut alice = user(&client, "alice").await;
    let mut body = alice.setup_json();
    body["recovery_key"] = Value::Null;
    alice.recovery = None;
    body["no_recovery"] = json!(true);
    let (s, state) = post(&client, &alice.token, "/api/v1/e2ee/account", body).await;
    assert_eq!(s, Status::Ok, "{state}");
    assert!(state["no_recovery_at"].is_string());
    assert_eq!(state["has_recovery_path"], false);
    assert_eq!(state["recovery_key"], Value::Null);
    let (_, log) = get(&client, &alice.token, "/api/v1/e2ee/security-log").await;
    assert!(log["events"]
        .as_array()
        .unwrap()
        .iter()
        .any(|e| e["kind"] == "no_recovery"));

    // The password slot is the only way in, so it can't go.
    let password_slot = alice.password_slot_id.unwrap().to_hyphenated();
    let url = format!("/api/v1/e2ee/slots/{password_slot}");
    let (s, v) = delete(
        &client,
        &alice.token,
        &url,
        json!({ "password": alice.login_secret() }),
    )
    .await;
    assert_eq!((s, code(&v)), (Status::Conflict, "device_required"), "{v}");

    // Adding a recovery key clears "no recovery".
    let recovery_key = alice.new_recovery_key();
    let add = json!({ "password": alice.login_secret(), "recovery_key": recovery_key });
    let (s, state) = post(&client, &alice.token, "/api/v1/e2ee/slots", add.clone()).await;
    assert_eq!(s, Status::Ok, "{state}");
    assert_eq!(state["no_recovery_at"], Value::Null);
    assert_eq!(state["has_recovery_path"], true);
    // A second one without `replaces` is a conflict.
    let (s, _) = post(&client, &alice.token, "/api/v1/e2ee/slots", add).await;
    assert_eq!(s, Status::Conflict);

    // Removing the only recovery path needs "no recovery" in the same request.
    let slot_id = alice.recovery.as_ref().unwrap().slot_id.to_hyphenated();
    let url = format!("/api/v1/e2ee/slots/{slot_id}");
    let (s, v) = delete(
        &client,
        &alice.token,
        &url,
        json!({ "password": alice.login_secret() }),
    )
    .await;
    assert_eq!(
        (s, code(&v)),
        (Status::Conflict, "recovery_path_required"),
        "{v}"
    );
    let (s, state) = delete(
        &client,
        &alice.token,
        &url,
        json!({ "password": alice.login_secret(), "no_recovery": true }),
    )
    .await;
    assert_eq!(s, Status::Ok, "{state}");
    assert!(state["no_recovery_at"].is_string());
    assert_eq!(state["recovery_key"], Value::Null);
    // Nothing to recover with now.
    let ch = start(&client, "alice").await;
    assert_ne!(ch["user_id"], json!(alice.user_id));
}

#[tokio::test]
async fn replacing_the_recovery_key_is_a_compare_and_swap() {
    let tmp = tempfile::tempdir().unwrap();
    let client = server(&tmp, true).await;
    let (mut alice, _) = e2ee_user(&client, "alice").await;
    let old = alice.recovery.take().unwrap();

    let new_key = alice.new_recovery_key();
    let body = json!({
        "password": alice.login_secret(),
        "recovery_key": new_key,
        "replaces": old.slot_id.to_hyphenated(),
    });
    let (s, state) = post(&client, &alice.token, "/api/v1/e2ee/slots", body.clone()).await;
    assert_eq!(s, Status::Ok, "{state}");
    let new = alice.recovery.as_ref().unwrap();
    assert_eq!(
        state["recovery_key"]["recovery_id"],
        new.recovery_id.to_hyphenated()
    );
    // The same request again: the slot it replaces is gone.
    let (s, v) = post(&client, &alice.token, "/api/v1/e2ee/slots", body).await;
    assert_eq!((s, code(&v)), (Status::Conflict, "conflict"));

    // The old key no longer opens anything, the new one does.
    assert_eq!(open(&client, &alice, &old.key).await.0, Status::Forbidden);
    let new = alice.recovery.take().unwrap();
    assert_eq!(open(&client, &alice, &new.key).await.0, Status::Ok);
}

async fn challenges(client: &Client) -> i64 {
    let pool = client.rocket().state::<crate::db::DbPool>().unwrap();
    sqlx::query_scalar("SELECT COUNT(*) FROM e2ee_recovery_challenges")
        .fetch_one(pool)
        .await
        .unwrap()
}

#[tokio::test]
async fn every_name_costs_a_stored_challenge() {
    let tmp = tempfile::tempdir().unwrap();
    let client = server(&tmp, true).await;
    let (alice, _) = e2ee_user(&client, "alice").await;

    // A name without a recovery key writes a challenge like a real one does,
    // so the answer takes as long.
    let before = challenges(&client).await;
    let unknown = start(&client, "nobody-here").await;
    assert_eq!(challenges(&client).await, before + 1);
    start(&client, &alice.username).await;
    assert_eq!(challenges(&client).await, before + 2);

    // That challenge never opens or finishes anything.
    let (s, v) = anon(
        &client,
        "/api/v1/e2ee/recover/open",
        json!({ "challenge_id": unknown["challenge_id"], "signature": b(&[1; 65]) }),
    )
    .await;
    assert_eq!((s, code(&v)), (Status::Forbidden, "bad_passphrase"));
    let pk = derive(NEW_PASSWORD, &salt16());
    let (s, _) = anon(
        &client,
        "/api/v1/e2ee/recover/finish",
        json!({ "challenge_id": unknown["challenge_id"], "kdf_salt": b(&salt16()), "auth_key": auth_text(&pk) }),
    )
    .await;
    assert_eq!(s, Status::Forbidden);
}

#[tokio::test]
async fn a_replaced_recovery_key_cant_finish() {
    let tmp = tempfile::tempdir().unwrap();
    let client = server(&tmp, true).await;
    let (mut alice, _) = e2ee_user(&client, "alice").await;
    let old = alice.recovery.take().unwrap();

    // Opened with the old key...
    let (s, v) = open(&client, &alice, &old.key).await;
    assert_eq!(s, Status::Ok, "{v}");
    let challenge_id = v["challenge"]["challenge_id"].clone();

    // ...which the account then replaces.
    let body = json!({
        "password": alice.login_secret(),
        "recovery_key": alice.new_recovery_key(),
        "replaces": old.slot_id.to_hyphenated(),
    });
    let (s, state) = post(&client, &alice.token, "/api/v1/e2ee/slots", body).await;
    assert_eq!(s, Status::Ok, "{state}");

    let salt = salt16();
    let pk = derive(NEW_PASSWORD, &salt);
    let finish = json!({
        "challenge_id": challenge_id,
        "kdf_salt": b(&salt),
        "auth_key": auth_text(&pk),
        "password_slot": alice.password_slot(&pk.slot_key),
    });
    let (s, v) = anon(&client, "/api/v1/e2ee/recover/finish", finish).await;
    assert_eq!((s, code(&v)), (Status::Forbidden, "bad_passphrase"), "{v}");
    // Nothing changed: still signed in, the old password still works.
    assert_eq!(
        get(&client, &alice.token, "/api/v1/e2ee/account").await.0,
        Status::Ok
    );
    assert_eq!(alice.login(&client, PASSWORD).await.0, 200);
}

#[tokio::test]
async fn finishing_is_rate_limited() {
    let tmp = tempfile::tempdir().unwrap();
    let client = server(&tmp, true).await;
    let body = json!({
        "challenge_id": uuid::Uuid::new_v4().to_string(),
        "kdf_salt": b(&salt16()),
    });
    for _ in 0..10 {
        let (s, _) = anon(&client, "/api/v1/e2ee/recover/finish", body.clone()).await;
        assert_eq!(s, Status::Forbidden);
    }
    let (s, v) = anon(&client, "/api/v1/e2ee/recover/finish", body).await;
    assert_eq!((s, code(&v)), (Status::TooManyRequests, "rate_limited"));
    // Its own budget: starting a recovery still works.
    start(&client, "someone").await;
}
