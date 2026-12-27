//! E2EE devices: approving itself, removing, "Secure my account".

use irondrive_crypto::account::AccountKeys;
use irondrive_crypto::records::key_continuity;
use irondrive_crypto::seal::KEM_XWING;
use irondrive_crypto::slots::{self, SlotKind, SlotRecipient, SlotRecord};
use irondrive_crypto::Key;
use rocket::http::Status;
use rocket::local::asynchronous::Client;
use rocket::serde::json::serde_json::{json, Value};

use super::client::{b, slot_json, unb};
use super::new_device::{device_slot, self_approval, NewDevice};
use super::{anon, code, delete, e2ee_user, get, post, server, user, Account};

/// A device signed in normally that opens the ARK with the password and
/// approves itself (§11.2 step 4).
pub(super) async fn approved(
    client: &Client,
    alice: &Account,
    name: &str,
    kind: &str,
) -> NewDevice {
    let device = NewDevice::sign_in(client, alice, name, false).await;
    let ark = alice
        .open_with_password(client, &device.token, &alice.password)
        .await;
    assert_eq!(ark, alice.ark);
    let (s, v) = post(
        client,
        &device.token,
        &device.url("approve"),
        self_approval(alice, &device, kind),
    )
    .await;
    assert_eq!(s, Status::Ok, "{v}");
    device
}

fn kinds(state: &Value) -> Vec<i64> {
    state["slots"]
        .as_array()
        .unwrap()
        .iter()
        .map(|s| s["kind"].as_i64().unwrap())
        .collect()
}

#[tokio::test]
async fn a_device_approves_itself_and_goes_with_its_slot() {
    let tmp = tempfile::tempdir().unwrap();
    let client = server(&tmp, true).await;
    let (alice, _) = e2ee_user(&client, "alice").await;
    let device = approved(&client, &alice, "Desktop", "app").await;
    assert_eq!(device.open(&client, &alice).await, alice.ark);
    // Once is enough.
    let (s, _) = post(
        &client,
        &device.token,
        &device.url("approve"),
        self_approval(&alice, &device, "app"),
    )
    .await;
    assert_eq!(s, Status::Conflict);

    // Removing the device takes its token and its slot in one go (with the
    // password: it's another device that can open the files).
    let (s, _) = delete(
        &client,
        &alice.token,
        &format!("/api/v1/devices/{}", device.id),
        json!({ "password": alice.login_secret() }),
    )
    .await;
    assert_eq!(s, Status::Ok);
    let (s, v) = get(&client, &device.token, "/api/v1/e2ee/account").await;
    assert_eq!((s, code(&v)), (Status::Unauthorized, "token_revoked"));
    let (_, state) = get(&client, &alice.token, "/api/v1/e2ee/account").await;
    assert_eq!(kinds(&state), [2, 3]);
    assert_eq!(state["devices"], json!([]));
    let (_, log) = get(&client, &alice.token, "/api/v1/e2ee/security-log").await;
    assert_eq!(log["events"][0]["kind"], "device_removed");

    // Pending sign-ins are only for E2EE accounts.
    let bob = user(&client, "bob").await;
    let (s, v) = anon(
        &client,
        "/api/v1/auth/login",
        json!({ "username": "bob", "password": bob.password, "device_name": "x", "pending": true }),
    )
    .await;
    assert_eq!(s, Status::UnprocessableEntity, "{v}");
}

#[tokio::test]
async fn the_last_way_in_stays() {
    let tmp = tempfile::tempdir().unwrap();
    let client = server(&tmp, true).await;
    let mut alice = user(&client, "alice").await;
    let mut body = alice.setup_json();
    body["recovery_key"] = Value::Null;
    body["no_recovery"] = json!(true);
    alice.recovery = None;
    let (s, v) = post(&client, &alice.token, "/api/v1/e2ee/account", body).await;
    assert_eq!(s, Status::Ok, "{v}");
    let device = approved(&client, &alice, "Phone browser", "browser").await;

    // With a device in place, the password slot can go (§11.3).
    let slot = alice.password_slot_id.unwrap().to_hyphenated();
    let (s, state) = delete(
        &client,
        &alice.token,
        &format!("/api/v1/e2ee/slots/{slot}"),
        json!({ "password": alice.login_secret() }),
    )
    .await;
    assert_eq!(s, Status::Ok, "{state}");
    assert_eq!(kinds(&state), [1]);
    // The password still signs in.
    assert_eq!(alice.login(&client, &alice.password).await.0, 200);

    // Now the device is the only way in: it can't be removed, signed out or
    // signed out from elsewhere.
    let url = format!("/api/v1/devices/{}", device.id);
    let password = json!({ "password": alice.login_secret() });
    let (s, v) = delete(&client, &alice.token, &url, password.clone()).await;
    assert_eq!((s, code(&v)), (Status::Conflict, "last_slot"));
    let (s, v) = post(&client, &device.token, "/api/v1/auth/logout", json!({})).await;
    assert_eq!((s, code(&v)), (Status::Conflict, "last_slot"));
    let (s, v) = post(
        &client,
        &alice.token,
        "/api/v1/devices/sign-out-others",
        password,
    )
    .await;
    assert_eq!((s, code(&v)), (Status::Conflict, "last_slot"));
    assert_eq!(device.open(&client, &alice).await, alice.ark);
}

#[tokio::test]
async fn the_desktop_app_sets_up_with_its_own_slot() {
    let tmp = tempfile::tempdir().unwrap();
    let client = server(&tmp, true).await;
    let mut alice = user(&client, "alice").await;
    // Signed in from the app before E2EE is on.
    let (s, v) = anon(
        &client,
        "/api/v1/auth/login",
        json!({ "username": "alice", "password": alice.password, "device_name": "Desktop" }),
    )
    .await;
    assert_eq!(s, Status::Ok);
    let mut device = NewDevice::with_keys("Desktop");
    device.id = v["device"]["id"].as_str().unwrap().into();
    device.did = irondrive_crypto::Id::parse(&device.id).unwrap();
    device.token = v["token"].as_str().unwrap().into();

    let mut body = alice.setup_json();
    body["recovery_key"] = Value::Null;
    alice.recovery = None;
    let mut add = self_approval(&alice, &device, "app");
    add["keys"] = device.keys_json();
    body["device"] = json!({
        "kind": "app",
        "keys": add["keys"],
        "certificate": add["certificate"],
        "slot": add["slot"],
    });
    // From a session it can't add a device.
    let (s, _) = post(&client, &alice.token, "/api/v1/e2ee/account", body.clone()).await;
    assert_eq!(s, Status::UnprocessableEntity);
    // The app plus the password is a recovery path: no "no recovery" needed.
    let (s, state) = post(&client, &device.token, "/api/v1/e2ee/account", body).await;
    assert_eq!(s, Status::Ok, "{state}");
    assert_eq!(state["has_recovery_path"], true);
    assert_eq!(state["no_recovery_at"], Value::Null);
    assert_eq!(kinds(&state), [1, 2]);
    assert_eq!(device.open(&client, &alice).await, alice.ark);
}

/// The rotation request for `alice` to a new ARK and new keys, keeping
/// `keep` and removing `remove`. Moves `alice` to the new ARK and keys.
pub(super) fn rotation(
    alice: &mut Account,
    keep: &[&NewDevice],
    remove: Option<&NewDevice>,
) -> Value {
    let old_keys = std::mem::replace(&mut alice.keys, AccountKeys::generate().unwrap());
    alice.ark = Key::generate().unwrap();
    alice.ark_version = 2;
    let bundle = alice
        .keys
        .bundle(&alice.uid, 2, crate::services::e2ee::now_secs());
    let continuity = old_keys
        .signing()
        .sign(&key_continuity(&alice.uid, 1, &bundle).unwrap());
    let mut bundle_json = alice.bundle_json(2);
    bundle_json["created_at"] = json!(bundle.created_at);
    bundle_json["signature"] = json!(b(&alice.keys.sign_bundle(&bundle)));
    bundle_json["continuity_signature"] = json!(b(&continuity));

    let current: &Account = alice;
    let mut new_slots: Vec<Value> = keep
        .iter()
        .map(|d| device_slot(current, &d.did, &d.keys(), irondrive_crypto::Id::NIL))
        .collect();
    let recovery = alice.recovery.as_ref().unwrap();
    let rk = recovery.keys(&alice.uid);
    let recipient = SlotRecipient::Recovery {
        recovery_id: recovery.recovery_id,
    };
    let sealed =
        slots::seal_slot(rk.kem.public_key(), &recipient, &alice.uid, 2, &alice.ark).unwrap();
    new_slots.push(slot_json(
        &SlotRecord {
            slot_id: super::client::new_id(),
            user_id: alice.uid,
            kind: SlotKind::Recovery,
            ark_version: 2,
            recipient_id: recovery.recovery_id,
            recipient_key_version: 0,
            kem_id: KEM_XWING,
            sealed_ark: sealed,
            created_by_device: irondrive_crypto::Id::NIL,
        },
        &alice.keys,
    ));
    let pk = alice.password_keys();
    new_slots.push(alice.password_slot(&pk.slot_key));
    json!({
        "password": alice.login_secret(),
        "expected": { "ark_version": 1, "key_version": 1 },
        "bundle": bundle_json,
        "enc_private": [
            { "key_version": 1, "data": b(&old_keys.wrap(&alice.ark, &alice.uid, 1, 2).unwrap()) },
            { "key_version": 2, "data": b(&alice.keys.wrap(&alice.ark, &alice.uid, 2, 2).unwrap()) },
        ],
        "slots": new_slots,
        "remove_device": remove.map(|d| d.id.clone()),
    })
}

#[tokio::test]
async fn secure_my_account_rotates_everything_and_removes_the_device() {
    let tmp = tempfile::tempdir().unwrap();
    let client = server(&tmp, true).await;
    let (mut alice, _) = e2ee_user(&client, "alice").await;
    let desktop = approved(&client, &alice, "Desktop", "app").await;
    let stolen = approved(&client, &alice, "Laptop", "app").await;
    let url = "/api/v1/e2ee/account/rotate";

    let body = rotation(&mut alice, &[&desktop], Some(&stolen));
    // Without the continuity signature, or with one by the wrong key.
    let mut bad = body.clone();
    bad["bundle"]["continuity_signature"] = Value::Null;
    let (s, v) = post(&client, &alice.token, url, bad).await;
    assert_eq!((s, code(&v)), (Status::UnprocessableEntity, "malformed"));
    let mut bad = body.clone();
    bad["bundle"]["continuity_signature"] = bad["bundle"]["signature"].clone();
    let (s, v) = post(&client, &alice.token, url, bad).await;
    assert_eq!(
        (s, code(&v)),
        (Status::UnprocessableEntity, "bad_signature")
    );
    // Leaving out a device that stays.
    let mut bad = body.clone();
    bad["slots"].as_array_mut().unwrap().remove(0);
    let (s, _) = post(&client, &alice.token, url, bad).await;
    assert_eq!(s, Status::Conflict);

    let (s, state) = post(&client, &alice.token, url, body.clone()).await;
    assert_eq!(s, Status::Ok, "{state}");
    assert_eq!(
        (state["ark_version"].clone(), state["key_version"].clone()),
        (json!(2), json!(2))
    );
    assert!(state["bundles"][1]["continuity_signature"].is_string());
    assert!(state["slots"]
        .as_array()
        .unwrap()
        .iter()
        .all(|s| s["ark_version"] == 2));
    assert_eq!(kinds(&state), [1, 2, 3]);
    assert_eq!(state["devices"].as_array().unwrap().len(), 1);
    // Done once: the same request again finds other versions.
    let (s, _) = post(&client, &alice.token, url, body).await;
    assert_eq!(s, Status::Conflict);

    // The stolen device is out; the one that stays opens the new ARK, and
    // so do the password and the recovery key.
    let (s, v) = get(&client, &stolen.token, "/api/v1/e2ee/account").await;
    assert_eq!((s, code(&v)), (Status::Unauthorized, "token_revoked"));
    assert_eq!(desktop.open(&client, &alice).await, alice.ark);
    let ark = alice
        .open_with_password(&client, &alice.token, &alice.password)
        .await;
    assert_eq!(ark, alice.ark);
    let recovery_slot = state["slots"]
        .as_array()
        .unwrap()
        .iter()
        .find(|s| s["kind"] == 3)
        .unwrap();
    let recovery = alice.recovery.as_ref().unwrap();
    let opened = slots::open_slot(
        &recovery.keys(&alice.uid).kem,
        &SlotRecipient::Recovery {
            recovery_id: recovery.recovery_id,
        },
        &alice.uid,
        2,
        &unb(&recovery_slot["sealed_ark"]),
    )
    .unwrap();
    assert_eq!(opened, alice.ark);
    let (_, log) = get(&client, &alice.token, "/api/v1/e2ee/security-log").await;
    let kinds_logged: Vec<&str> = log["events"]
        .as_array()
        .unwrap()
        .iter()
        .map(|e| e["kind"].as_str().unwrap())
        .collect();
    assert!(kinds_logged.contains(&"account_secured") && kinds_logged.contains(&"device_removed"));
}

#[tokio::test]
async fn recovery_signs_devices_out_and_drops_their_slots() {
    let tmp = tempfile::tempdir().unwrap();
    let client = server(&tmp, true).await;
    let (mut alice, _) = e2ee_user(&client, "alice").await;
    let device = approved(&client, &alice, "Desktop", "app").await;
    let recovery = alice.recovery.take().unwrap();

    let (_, ch) = anon(
        &client,
        "/api/v1/e2ee/recover/start",
        json!({ "username": "alice" }),
    )
    .await;
    let keys = recovery.keys(&alice.uid);
    let (s, v) = anon(
        &client,
        "/api/v1/e2ee/recover/open",
        json!({ "challenge_id": ch["challenge_id"], "signature": alice.sign_challenge(&keys, &ch) }),
    )
    .await;
    assert_eq!(s, Status::Ok, "{v}");
    let pk = alice.password_keys();
    let body = json!({
        "challenge_id": ch["challenge_id"],
        "kdf_salt": b(&alice.kdf_salt),
        "auth_key": super::client::auth_text(&pk),
        "password_slot": alice.password_slot(&pk.slot_key),
    });
    let (s, v) = anon(&client, "/api/v1/e2ee/recover/finish", body).await;
    assert_eq!(s, Status::Ok, "{v}");
    assert_eq!(v["signed_out"]["devices"], 1);
    let (s, _) = get(&client, &device.token, "/api/v1/e2ee/account").await;
    assert_eq!(s, Status::Unauthorized);
    let (_, token) = alice.login(&client, &alice.password).await;
    let (_, state) = get(
        &client,
        token["token"].as_str().unwrap(),
        "/api/v1/e2ee/account",
    )
    .await;
    assert_eq!(kinds(&state), [2, 3]);
    assert_eq!(state["devices"], json!([]));
}

#[tokio::test]
async fn a_rotation_rechecks_what_it_reseals_in_its_transaction() {
    use crate::services::e2ee::rotate;
    let tmp = tempfile::tempdir().unwrap();
    let client = server(&tmp, true).await;
    let pool = client.rocket().state::<crate::db::DbPool>().unwrap();
    let (mut alice, _) = e2ee_user(&client, "alice").await;
    let desktop = approved(&client, &alice, "Desktop", "app").await;
    let recovery_slot = alice.recovery.as_ref().unwrap().slot_id.to_hyphenated();
    let password = alice.login_secret();

    // The rotation passes its checks...
    let body = rotation(&mut alice, &[&desktop], None);
    let req: rotate::RotateRequest = rocket::serde::json::serde_json::from_value(body).unwrap();
    let checked = rotate::check(pool, &alice.user_id, &req).await.unwrap();
    // ...then the recovery key goes, before the rotation's transaction.
    let (s, v) = delete(
        &client,
        &alice.token,
        &format!("/api/v1/e2ee/slots/{recovery_slot}"),
        json!({ "password": password }),
    )
    .await;
    assert_eq!(s, Status::Ok, "{v}");
    let err = rotate::apply(pool, &alice.user_id, &req, checked)
        .await
        .unwrap_err();
    assert_eq!(err.status(), Status::Conflict);
    // Nothing moved: no recovery slot came back for a key that's gone.
    let (_, state) = get(&client, &alice.token, "/api/v1/e2ee/account").await;
    assert_eq!(state["ark_version"], 1);
    assert_eq!(kinds(&state), [1, 2]);
    assert_eq!(state["recovery_key"], Value::Null);
}

#[tokio::test]
async fn slot_changes_check_the_ark_version_in_their_transaction() {
    use crate::services::e2ee::{account, recovery::RecoveryKeyIn};
    let tmp = tempfile::tempdir().unwrap();
    let client = server(&tmp, true).await;
    let pool = client.rocket().state::<crate::db::DbPool>().unwrap();
    let (mut alice, _) = e2ee_user(&client, "alice").await;
    let desktop = approved(&client, &alice, "Desktop", "app").await;
    let before = account::find(pool, &alice.user_id).await.unwrap().unwrap();
    let kept = alice.recovery.as_ref().unwrap().recovery_id.to_hyphenated();

    // A new recovery key made for the first ARK...
    let current = alice.recovery.take();
    let stale = alice.new_recovery_key();
    alice.recovery = current;
    // ...while the account moves on to a second one.
    let body = rotation(&mut alice, &[&desktop], None);
    let (s, v) = post(&client, &alice.token, "/api/v1/e2ee/account/rotate", body).await;
    assert_eq!(s, Status::Ok, "{v}");

    // Checked against the old ARK, it can't land next to the new one.
    let key: RecoveryKeyIn = rocket::serde::json::serde_json::from_value(stale).unwrap();
    let err = crate::services::e2ee::slots::add_recovery_key(pool, &before, &key, None)
        .await
        .unwrap_err();
    assert_eq!(err.status(), Status::Conflict);
    let (_, state) = get(&client, &alice.token, "/api/v1/e2ee/account").await;
    assert_eq!(state["recovery_key"]["recovery_id"], kept);
    assert_eq!(kinds(&state), [1, 2, 3]);
}
