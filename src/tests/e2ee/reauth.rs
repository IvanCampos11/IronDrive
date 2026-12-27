//! Removing another device that can open the account's files needs the
//! password or the recovery key (`services::e2ee::reauth`), so a stolen
//! device that's still signed in can't lock the owner out.

use rocket::http::Status;
use rocket::local::asynchronous::Client;
use rocket::serde::json::serde_json::{json, Value};

use super::devices::approved;
use super::new_device::NewDevice;
use super::{anon, auth_header, code, delete, e2ee_user, get, post, server};

fn url(device: &NewDevice) -> String {
    format!("/api/v1/devices/{}", device.id)
}

/// The body asking for a challenge to remove `device`.
fn remove(device: &NewDevice) -> Value {
    json!({ "action": "remove_device", "device_id": device.id })
}

/// `DELETE` without any body.
async fn bare_delete(client: &Client, token: &str, url: &str) -> (Status, Value) {
    let r = client
        .delete(url.to_string())
        .header(auth_header(token))
        .dispatch()
        .await;
    let status = r.status();
    let text = r.into_string().await.unwrap_or_default();
    (
        status,
        rocket::serde::json::serde_json::from_str(&text).unwrap_or(Value::Null),
    )
}

#[tokio::test]
async fn removing_another_slot_device_needs_the_password() {
    let tmp = tempfile::tempdir().unwrap();
    let client = server(&tmp, true).await;
    let (alice, _) = e2ee_user(&client, "alice").await;
    let laptop = approved(&client, &alice, "Laptop", "app").await;
    let phone = approved(&client, &alice, "Phone", "browser").await;

    // The phone, say stolen while signed in, can't remove the laptop.
    let (s, v) = bare_delete(&client, &phone.token, &url(&laptop)).await;
    assert_eq!((s, code(&v)), (Status::Forbidden, "reauth_required"), "{v}");
    let (s, v) = delete(&client, &phone.token, &url(&laptop), json!({})).await;
    assert_eq!((s, code(&v)), (Status::Forbidden, "reauth_required"));
    let (s, v) = delete(
        &client,
        &phone.token,
        &url(&laptop),
        json!({ "password": "not it" }),
    )
    .await;
    assert_eq!((s, code(&v)), (Status::Forbidden, "bad_passphrase"));
    // A session needs it too.
    let (s, v) = bare_delete(&client, &alice.token, &url(&laptop)).await;
    assert_eq!((s, code(&v)), (Status::Forbidden, "reauth_required"));
    assert_eq!(
        get(&client, &laptop.token, "/api/v1/devices").await.0,
        Status::Ok
    );

    // With the login password (the auth key) it goes, slot and all.
    let (s, v) = delete(
        &client,
        &phone.token,
        &url(&laptop),
        json!({ "password": alice.login_secret() }),
    )
    .await;
    assert_eq!(s, Status::Ok, "{v}");
    let (s, v) = get(&client, &laptop.token, "/api/v1/devices").await;
    assert_eq!((s, code(&v)), (Status::Unauthorized, "token_revoked"));
    let (_, state) = get(&client, &alice.token, "/api/v1/e2ee/account").await;
    assert!(state["slots"]
        .as_array()
        .unwrap()
        .iter()
        .all(|s| s["recipient_id"] != json!(laptop.id)));

    // Signing itself out needs nothing.
    let (s, v) = bare_delete(&client, &phone.token, &url(&phone)).await;
    assert_eq!(s, Status::Ok, "{v}");
}

#[tokio::test]
async fn devices_without_a_slot_go_as_before() {
    let tmp = tempfile::tempdir().unwrap();
    let client = server(&tmp, true).await;
    let (alice, _) = e2ee_user(&client, "alice").await;
    // Signed in as a device but never approved: it has no slot.
    let old_app = NewDevice::sign_in(&client, &alice, "Old app", false).await;
    let (s, v) = bare_delete(&client, &alice.token, &url(&old_app)).await;
    assert_eq!(s, Status::Ok, "{v}");
    // And signing out everywhere else needs nothing without slot devices.
    let (s, v) = post(
        &client,
        &alice.token,
        "/api/v1/devices/sign-out-others",
        json!({}),
    )
    .await;
    assert_eq!(s, Status::Ok, "{v}");
}

#[tokio::test]
async fn signing_out_everywhere_else_needs_it_too() {
    let tmp = tempfile::tempdir().unwrap();
    let client = server(&tmp, true).await;
    let (alice, _) = e2ee_user(&client, "alice").await;
    let laptop = approved(&client, &alice, "Laptop", "app").await;
    let (s, v) = post(
        &client,
        &alice.token,
        "/api/v1/devices/sign-out-others",
        json!({}),
    )
    .await;
    assert_eq!((s, code(&v)), (Status::Forbidden, "reauth_required"), "{v}");
    assert_eq!(
        get(&client, &laptop.token, "/api/v1/devices").await.0,
        Status::Ok
    );
    let (s, v) = post(
        &client,
        &alice.token,
        "/api/v1/devices/sign-out-others",
        json!({ "password": alice.login_secret() }),
    )
    .await;
    assert_eq!(s, Status::Ok, "{v}");
    assert_eq!(v["devices"], 1);
}

#[tokio::test]
async fn the_recovery_key_can_confirm_instead() {
    let tmp = tempfile::tempdir().unwrap();
    let client = server(&tmp, true).await;
    let (alice, _) = e2ee_user(&client, "alice").await;
    let recovery = alice.recovery.as_ref().expect("setup made a recovery key");
    let keys = recovery.keys(&alice.uid);
    let laptop = approved(&client, &alice, "Laptop", "app").await;
    let tablet = approved(&client, &alice, "Tablet", "browser").await;
    let phone = approved(&client, &alice, "Phone", "browser").await;

    let (s, ch) = post(
        &client,
        &phone.token,
        "/api/v1/e2ee/reauth",
        remove(&laptop),
    )
    .await;
    assert_eq!(s, Status::Ok, "{ch}");
    assert_eq!(ch["action"], json!(format!("remove_device:{}", laptop.id)));
    assert_eq!(
        ch["recovery_id"],
        json!(recovery.recovery_id.to_hyphenated())
    );
    let proof = json!({ "recovery_proof": {
        "challenge_id": ch["challenge_id"],
        "signature": alice.sign_challenge(&keys, &ch),
    }});
    let (s, v) = delete(&client, &phone.token, &url(&laptop), proof.clone()).await;
    assert_eq!(s, Status::Ok, "{v}");
    // A proof is used once.
    let (s, v) = delete(&client, &phone.token, &url(&tablet), proof).await;
    assert_eq!((s, code(&v)), (Status::Forbidden, "bad_passphrase"));

    // A signature by another key doesn't do.
    let (_, ch) = post(
        &client,
        &phone.token,
        "/api/v1/e2ee/reauth",
        remove(&tablet),
    )
    .await;
    let other = super::client::Recovery {
        key: irondrive_crypto::recovery::RecoveryKey::generate().unwrap(),
        recovery_id: recovery.recovery_id,
        salt: recovery.salt,
        slot_id: recovery.slot_id,
    };
    let forged = json!({ "recovery_proof": {
        "challenge_id": ch["challenge_id"],
        "signature": alice.sign_challenge(&other.keys(&alice.uid), &ch),
    }});
    let (s, v) = delete(&client, &phone.token, &url(&tablet), forged).await;
    assert_eq!((s, code(&v)), (Status::Forbidden, "bad_passphrase"));

    // These challenges aren't recovery sign-in challenges.
    let (_, ch) = post(
        &client,
        &phone.token,
        "/api/v1/e2ee/reauth",
        remove(&tablet),
    )
    .await;
    let (s, _) = anon(
        &client,
        "/api/v1/e2ee/recover/open",
        json!({ "challenge_id": ch["challenge_id"], "signature": alice.sign_challenge(&keys, &ch) }),
    )
    .await;
    assert_eq!(s, Status::Forbidden);
    assert_eq!(
        get(&client, &tablet.token, "/api/v1/devices").await.0,
        Status::Ok
    );
}

#[tokio::test]
async fn a_recovery_proof_only_confirms_what_it_was_made_for() {
    let tmp = tempfile::tempdir().unwrap();
    let client = server(&tmp, true).await;
    let (alice, _) = e2ee_user(&client, "alice").await;
    let keys = alice.recovery.as_ref().unwrap().keys(&alice.uid);
    let laptop = approved(&client, &alice, "Laptop", "app").await;
    let tablet = approved(&client, &alice, "Tablet", "browser").await;
    let phone = approved(&client, &alice, "Phone", "browser").await;
    let reauth = |body: Value| {
        let client = &client;
        let token = phone.token.clone();
        async move { post(client, &token, "/api/v1/e2ee/reauth", body).await }
    };

    // Asking needs a known action.
    let (s, v) = reauth(json!({})).await;
    assert_eq!(
        (s, code(&v)),
        (Status::BadRequest, "invalid_request"),
        "{v}"
    );
    for body in [
        json!({ "action": "remove_device" }),
        json!({ "action": "sign_out_others", "device_id": laptop.id }),
        json!({ "action": "recover" }),
    ] {
        let (s, v) = reauth(body.clone()).await;
        assert_eq!(
            (s, code(&v)),
            (Status::UnprocessableEntity, "validation"),
            "{body}"
        );
    }

    // Made for the laptop: it doesn't remove the tablet, and that try
    // used it up, so it can't remove the laptop afterwards either.
    let (_, ch) = reauth(remove(&laptop)).await;
    let proof = json!({ "recovery_proof": {
        "challenge_id": ch["challenge_id"],
        "signature": alice.sign_challenge(&keys, &ch),
    }});
    let (s, v) = delete(&client, &phone.token, &url(&tablet), proof.clone()).await;
    assert_eq!((s, code(&v)), (Status::Forbidden, "bad_passphrase"), "{v}");
    let (s, v) = delete(&client, &phone.token, &url(&laptop), proof).await;
    assert_eq!((s, code(&v)), (Status::Forbidden, "bad_passphrase"), "{v}");
    for d in [&laptop, &tablet] {
        assert_eq!(
            get(&client, &d.token, "/api/v1/devices").await.0,
            Status::Ok
        );
    }

    // Made for removing one device, it doesn't sign everyone else out.
    let (_, ch) = reauth(remove(&laptop)).await;
    let proof = json!({ "recovery_proof": {
        "challenge_id": ch["challenge_id"],
        "signature": alice.sign_challenge(&keys, &ch),
    }});
    let (s, v) = post(
        &client,
        &alice.token,
        "/api/v1/devices/sign-out-others",
        proof,
    )
    .await;
    assert_eq!((s, code(&v)), (Status::Forbidden, "bad_passphrase"), "{v}");
}

/// Its own test, so the attempts above don't use up the password budget.
#[tokio::test]
async fn a_recovery_proof_only_confirms_for_its_own_account() {
    let tmp = tempfile::tempdir().unwrap();
    let client = server(&tmp, true).await;
    let (alice, _) = e2ee_user(&client, "alice").await;
    let keys = alice.recovery.as_ref().unwrap().keys(&alice.uid);
    for name in ["Laptop", "Tablet", "Phone"] {
        approved(&client, &alice, name, "browser").await;
    }

    // Another account's challenge isn't this one's.
    let (bob, _) = e2ee_user(&client, "bob").await;
    let bob_keys = bob.recovery.as_ref().unwrap().keys(&bob.uid);
    let (_, ch) = post(
        &client,
        &bob.token,
        "/api/v1/e2ee/reauth",
        json!({ "action": "sign_out_others" }),
    )
    .await;
    let proof = json!({ "recovery_proof": {
        "challenge_id": ch["challenge_id"],
        "signature": bob.sign_challenge(&bob_keys, &ch),
    }});
    let (s, v) = post(
        &client,
        &alice.token,
        "/api/v1/devices/sign-out-others",
        proof,
    )
    .await;
    assert_eq!((s, code(&v)), (Status::Forbidden, "bad_passphrase"), "{v}");

    // The right one works, for what it was made for.
    let (s, ch) = post(
        &client,
        &alice.token,
        "/api/v1/e2ee/reauth",
        json!({ "action": "sign_out_others" }),
    )
    .await;
    assert_eq!(ch["action"], "sign_out_others", "{ch}");
    assert_eq!(s, Status::Ok);
    let proof = json!({ "recovery_proof": {
        "challenge_id": ch["challenge_id"],
        "signature": alice.sign_challenge(&keys, &ch),
    }});
    let (s, v) = post(
        &client,
        &alice.token,
        "/api/v1/devices/sign-out-others",
        proof,
    )
    .await;
    assert_eq!(s, Status::Ok, "{v}");
    assert_eq!(v["devices"], 3);
}

#[tokio::test]
async fn the_challenge_route_is_off_without_e2ee() {
    let tmp = tempfile::tempdir().unwrap();
    let client = server(&tmp, false).await;
    let (s, _) = post(
        &client,
        "x".repeat(40).as_str(),
        "/api/v1/e2ee/reauth",
        json!({}),
    )
    .await;
    assert_eq!(s, Status::NotFound, "E2EE off: no route");
}
