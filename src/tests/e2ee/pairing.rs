//! Pairing a new device (e2ee.md §11.2).

use irondrive_crypto::codes::{check_pairing_commitment, check_pairing_qr, pairing_digits};
use irondrive_crypto::records::PublicKeys;
use irondrive_crypto::sign::SigningKey;
use irondrive_crypto::{Id, Key};
use rocket::http::Status;
use rocket::local::asynchronous::Client;
use rocket::serde::json::serde_json::{json, Value};

use super::client::{b, unb};
use super::new_device::{approval, random32, NewDevice};
use super::{code, e2ee_user, get, post, server, Account};

fn revealed_keys(p: &Value) -> PublicKeys {
    PublicKeys::from_parts(
        p["sig_alg"].as_u64().unwrap() as u8,
        &unb(&p["sig_pub"]),
        p["kem_id"].as_u64().unwrap() as u16,
        &unb(&p["kem_pub"]),
    )
    .unwrap()
}

/// Steps 1–3 for `device`, approver `approver_token`, nonce `n`. Returns the
/// pairing as the approver sees it after the reveal.
async fn pair(client: &Client, device: &NewDevice, approver_token: &str, n: &[u8; 32]) -> Value {
    let (s, started) = post(
        client,
        &device.token,
        &device.url("commit"),
        json!({ "commitment": b(&device.commitment()), "kind": "app" }),
    )
    .await;
    assert_eq!(s, Status::Ok, "{started}");
    let pairing_id = started["pairing_id"].clone();
    let (s, v) = post(
        client,
        approver_token,
        &device.url("nonce"),
        json!({ "pairing_id": pairing_id, "nonce": b(n) }),
    )
    .await;
    assert_eq!(s, Status::Ok, "{v}");
    let (s, v) = post(
        client,
        &device.token,
        &device.url("reveal"),
        json!({ "pairing_id": pairing_id, "keys": device.keys_json(), "r": b(&device.r) }),
    )
    .await;
    assert_eq!(s, Status::Ok, "{v}");
    let (s, p) = get(client, approver_token, &device.url("pairing")).await;
    assert_eq!(s, Status::Ok, "{p}");
    p
}

fn approve_body(alice: &Account, device: &NewDevice, p: &Value) -> Value {
    let mut body = approval(alice, &device.did, &device.name, &revealed_keys(p));
    body["pairing_id"] = p["pairing_id"].clone();
    body
}

#[tokio::test]
async fn pairing_happy_path() {
    let tmp = tempfile::tempdir().unwrap();
    let client = server(&tmp, true).await;
    let (alice, _) = e2ee_user(&client, "alice").await;
    let device = NewDevice::sign_in(&client, &alice, "Desktop on Linux", true).await;

    // A pending token is good for pairing and nothing else.
    for url in [
        "/api/v1/e2ee/account",
        "/api/v1/library/list",
        "/api/v1/devices",
    ] {
        assert_eq!(
            get(&client, &device.token, url).await.0,
            Status::Unauthorized,
            "{url}"
        );
    }
    let (_, list) = get(&client, &alice.token, "/api/v1/devices").await;
    assert_eq!(list["devices"][0]["state"], "pending");

    // 1. The new device commits.
    let (s, started) = post(
        &client,
        &device.token,
        &device.url("commit"),
        json!({ "commitment": b(&device.commitment()), "kind": "app" }),
    )
    .await;
    assert_eq!(s, Status::Ok, "{started}");
    let pairing_id = started["pairing_id"].clone();
    // The approving side sees the commitment but no keys yet.
    let (_, p) = get(&client, &alice.token, &device.url("pairing")).await;
    assert_eq!(
        (p["state"].clone(), p["kem_pub"].clone()),
        (json!("committed"), Value::Null)
    );
    assert_eq!(p["device_name"], "Desktop on Linux");
    // 2. The approving side sends N.
    let n = random32();
    let (s, _) = post(
        &client,
        &alice.token,
        &device.url("nonce"),
        json!({ "pairing_id": pairing_id, "nonce": b(&n) }),
    )
    .await;
    assert_eq!(s, Status::Ok);
    // 3. The new device sees N and reveals its keys and R.
    let (_, p) = get(&client, &device.token, &device.url("pairing")).await;
    assert_eq!(p["state"], "nonce");
    let n_seen: [u8; 32] = unb(&p["nonce"]).try_into().unwrap();
    let (s, v) = post(
        &client,
        &device.token,
        &device.url("reveal"),
        json!({ "pairing_id": pairing_id, "keys": device.keys_json(), "r": b(&device.r) }),
    )
    .await;
    assert_eq!(s, Status::Ok, "{v}");

    // 4. Both screens show the same six digits; the QR code matches too.
    let (_, p) = get(&client, &alice.token, &device.url("pairing")).await;
    assert_eq!(p["state"], "revealed");
    let keys = revealed_keys(&p);
    let r: [u8; 32] = unb(&p["r"]).try_into().unwrap();
    assert!(check_pairing_commitment(&unb(&p["commitment"]), &keys, &r));
    assert_eq!(pairing_digits(&keys, &r, &n), device.digits(&n_seen));
    let pid = Id::parse(pairing_id.as_str().unwrap()).unwrap();
    assert!(check_pairing_qr(&device.qr(&pid), &pid, &keys));

    let (s, v) = post(
        &client,
        &alice.token,
        &device.url("approve"),
        approve_body(&alice, &device, &p),
    )
    .await;
    assert_eq!(s, Status::Ok, "{v}");

    // The token is a full one now, and the device opens its own slot.
    assert_eq!(device.open(&client, &alice).await, alice.ark);
    let (_, state) = get(&client, &device.token, "/api/v1/e2ee/account").await;
    let listed = &state["devices"][0];
    assert_eq!(listed["device_id"], json!(device.id));
    assert_eq!(listed["kind"], "app");
    assert_eq!(listed["cert_name"], "Desktop on Linux");
    assert_eq!(state["has_recovery_path"], true);
    let (_, log) = get(&client, &device.token, "/api/v1/e2ee/security-log").await;
    assert_eq!(log["events"][0]["kind"], "device_added");
    assert_eq!(log["events"][0]["device_id"], json!(device.id));
    assert_eq!(
        get(&client, &alice.token, &device.url("pairing")).await.0,
        Status::NotFound
    );
}

#[tokio::test]
async fn a_server_in_the_middle_gets_one_guess() {
    let tmp = tempfile::tempdir().unwrap();
    let client = server(&tmp, true).await;
    let (alice, _) = e2ee_user(&client, "alice").await;
    let (s, other) = alice.login(&client, super::PASSWORD).await;
    assert_eq!(s, 200);
    let other_session = other["token"].as_str().unwrap().to_string();
    let device = NewDevice::sign_in(&client, &alice, "Laptop", true).await;

    // Keys that aren't the committed ones are refused at reveal.
    let n = random32();
    let (_, started) = post(
        &client,
        &device.token,
        &device.url("commit"),
        json!({ "commitment": b(&device.commitment()), "kind": "app" }),
    )
    .await;
    let pairing_id = started["pairing_id"].clone();
    post(
        &client,
        &alice.token,
        &device.url("nonce"),
        json!({ "pairing_id": pairing_id, "nonce": b(&n) }),
    )
    .await;
    // A second N for the same commitment is refused: one guess per attempt.
    let (s, _) = post(
        &client,
        &other_session,
        &device.url("nonce"),
        json!({ "pairing_id": pairing_id, "nonce": b(&random32()) }),
    )
    .await;
    assert_eq!(s, Status::Conflict);
    let swapped = NewDevice::with_keys("Laptop");
    let (s, v) = post(
        &client,
        &device.token,
        &device.url("reveal"),
        json!({ "pairing_id": pairing_id, "keys": swapped.keys_json(), "r": b(&device.r) }),
    )
    .await;
    assert_eq!(
        (s, code(&v)),
        (Status::UnprocessableEntity, "bad_commitment")
    );
    // Approving before a reveal: nothing to approve.
    let mut body = approval(&alice, &device.did, "Laptop", &device.keys());
    body["pairing_id"] = pairing_id.clone();
    let (s, _) = post(&client, &alice.token, &device.url("approve"), body).await;
    assert_eq!(s, Status::Conflict);

    // A new attempt, completed properly.
    let p = pair(&client, &device, &alice.token, &random32()).await;
    // Only the client that sent N can approve.
    let (s, _) = post(
        &client,
        &other_session,
        &device.url("approve"),
        approve_body(&alice, &device, &p),
    )
    .await;
    assert_eq!(s, Status::Conflict);
    // A certificate over other keys than the revealed ones.
    let mut body = approval(&alice, &device.did, "Laptop", &swapped.keys());
    body["pairing_id"] = p["pairing_id"].clone();
    let (s, v) = post(&client, &alice.token, &device.url("approve"), body).await;
    assert_eq!(
        (s, code(&v)),
        (Status::UnprocessableEntity, "bad_signature")
    );
    // Nothing got approved by any of that.
    assert_eq!(
        get(&client, &device.token, "/api/v1/e2ee/account").await.0,
        Status::Unauthorized
    );

    // A server that swaps in keys of its own has to commit to them before it
    // sees N, so its digits match the real device's only by chance: here
    // they don't (fixed values, so the test is stable).
    let real = fixed_device(1);
    let fake = fixed_device(2);
    let n_real = [3u8; 32];
    let n_fake = [4u8; 32];
    assert_ne!(real.digits(&n_real), fake.digits(&n_fake));
    assert_ne!(real.digits(&n_real), fake.digits(&n_real));

    // And each attempt costs one of a few per device.
    for _ in 0..8 {
        post(
            &client,
            &device.token,
            &device.url("commit"),
            json!({ "commitment": b(&random32()), "kind": "app" }),
        )
        .await;
    }
    let (s, v) = post(
        &client,
        &device.token,
        &device.url("commit"),
        json!({ "commitment": b(&random32()), "kind": "app" }),
    )
    .await;
    assert_eq!((s, code(&v)), (Status::TooManyRequests, "rate_limited"));
}

fn fixed_device(seed: u8) -> NewDevice {
    let mut d = NewDevice::with_keys("fixed");
    d.signing = SigningKey::from_seed(&Key::from_bytes([seed; 32]));
    d.kem =
        irondrive_crypto::seal::KemSecretKey::from_seed(Key::from_bytes([seed + 10; 32])).unwrap();
    d.r = [seed + 20; 32];
    d
}

#[tokio::test]
async fn pairing_attempts_are_limited_per_account_too() {
    let tmp = tempfile::tempdir().unwrap();
    let client = server(&tmp, true).await;
    let (alice, _) = e2ee_user(&client, "alice").await;
    let commit = |d: &NewDevice| json!({ "commitment": b(&d.commitment()), "kind": "app" });
    let mut devices = Vec::new();
    for name in ["One", "Two", "Three"] {
        devices.push(NewDevice::sign_in(&client, &alice, name, true).await);
    }
    // Ten attempts per device, but twenty for the account in all: signing in
    // as another device doesn't buy more.
    for d in &devices[..2] {
        for _ in 0..10 {
            let (s, v) = post(&client, &d.token, &d.url("commit"), commit(d)).await;
            assert_eq!(s, Status::Ok, "{v}");
        }
    }
    let third = &devices[2];
    let (s, v) = post(&client, &third.token, &third.url("commit"), commit(third)).await;
    assert_eq!((s, code(&v)), (Status::TooManyRequests, "rate_limited"));
}
