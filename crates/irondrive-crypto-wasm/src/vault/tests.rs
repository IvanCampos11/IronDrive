//! Round trips through the vault, natively: what one client makes, another
//! opens. Errors are `JsError`s, which only exist in a browser, so these
//! test the paths that succeed; the browser tests (web/test) cover refusals.

use serde_json::{json, Value};

use super::Vault;
use crate::b64;

const USER: &str = "6f1d2c3b-4a59-4687-9a1b-2c3d4e5f6071";
const DEVICE: &str = "0b9c8d7e-6f5a-4b3c-8d2e-1f0a9b8c7d6e";
const NOW: f64 = 1_766_000_000.0;

fn v(text: &str) -> Value {
    serde_json::from_str(text).unwrap()
}

/// A new account with a password slot under `slot_key`.
fn account(slot_key: &[u8; 32]) -> (Vault, Value) {
    let mut vault = Vault::new();
    vault.create(USER).unwrap();
    let parts = v(&vault.setup_parts(NOW).unwrap());
    let handle = vault.add_slot_key(slot_key).unwrap();
    let slot = v(&vault.password_slot(handle).unwrap());
    let state = json!({
        "user_id": USER,
        "ark_version": 1,
        "key_version": 1,
        "bundles": [parts["bundle"]],
        "enc_private": parts["enc_private"],
        "slots": [slot],
    });
    (vault, state)
}

#[test]
fn a_password_slot_opens_in_another_vault() {
    let (_, state) = account(&[7; 32]);
    let mut other = Vault::new();
    let handle = other.add_slot_key(&[7; 32]).unwrap();
    let summary = v(&other
        .open_with_password(handle, &state.to_string())
        .unwrap());
    assert!(other.is_unlocked());
    assert_eq!(summary["user_id"], USER);
    assert_eq!(summary["sig_pub"], state["bundles"][0]["sig_pub"]);
    other.lock();
    assert!(!other.is_unlocked());
}

#[test]
fn a_remembered_browser_opens_with_its_stored_seeds() {
    let (mut vault, mut state) = account(&[1; 32]);
    let keys = v(&vault.new_device().unwrap());
    let body = v(&vault
        .self_approval(DEVICE, "Firefox on Linux", NOW)
        .unwrap());
    assert_eq!(body["kind"], "browser");
    assert_eq!(body["keys"], keys);
    assert_eq!(body["slot"]["recipient_id"], DEVICE);
    state["slots"]
        .as_array_mut()
        .unwrap()
        .push(body["slot"].clone());

    let seeds = vault.device_seeds().unwrap();
    let mut later = Vault::new();
    assert_eq!(v(&later.load_device(&seeds).unwrap()), keys);
    later.open_with_device(DEVICE, &state.to_string()).unwrap();
    assert!(later.is_unlocked());
}

#[test]
fn both_sides_of_a_pairing_show_the_same_digits() {
    let (approver, mut state) = account(&[2; 32]);
    let mut device = Vault::new();
    let keys = v(&device.new_device().unwrap());
    let commitment = device.pairing_commitment().unwrap();
    let reveal = v(&device.pairing_reveal().unwrap());
    let nonce = b64::encode(&[9; 32]);
    let pairing_id = "5a4b3c2d-1e0f-4a9b-8c7d-6e5f4a3b2c1d";

    let mut pairing = reveal["keys"].clone();
    pairing["r"] = reveal["r"].clone();
    pairing["commitment"] = json!(commitment);
    pairing["pairing_id"] = json!(pairing_id);
    let qr = device.pairing_qr(pairing_id).unwrap();
    let digits = approver
        .check_pairing(&pairing.to_string(), &nonce, Some(qr))
        .unwrap();
    assert_eq!(digits.len(), 6);
    assert_eq!(digits, device.pairing_digits(&nonce).unwrap());

    // The approver's slot opens on the new device.
    let approval = v(&approver
        .approval(DEVICE, "Desktop on Linux", &keys.to_string(), NOW)
        .unwrap());
    state["slots"]
        .as_array_mut()
        .unwrap()
        .push(approval["slot"].clone());
    device.open_with_device(DEVICE, &state.to_string()).unwrap();
    assert!(device.is_unlocked());
}

#[test]
fn a_recovery_key_signs_in_and_makes_a_new_password_slot() {
    let (mut vault, state) = account(&[3; 32]);
    let printed = vault.new_recovery_key().unwrap();
    assert!(vault.is_pending_recovery_key(&printed));
    let request = v(&vault.recovery_key_request().unwrap());
    let slot = &request["slot"];
    assert_eq!(slot["kind"], 3);

    let start = json!({
        "user_id": USER,
        "recovery_id": slot["recipient_id"],
        "salt": request["salt"],
    });
    let mut lost = Vault::new();
    lost.start_recovery(&printed, &start.to_string()).unwrap();
    let signature = lost
        .sign_recovery_challenge(&b64::encode(&[4; 32]))
        .unwrap();
    assert_eq!(b64::decode(&signature).unwrap().len(), 65);

    let opened = json!({
        "user_id": USER,
        "ark_version": 1,
        "key_version": 1,
        "bundle": state["bundles"][0],
        "enc_private": state["enc_private"],
        "slot": slot,
    });
    lost.open_with_recovery(&opened.to_string()).unwrap();
    assert!(lost.is_unlocked());
    let handle = lost.add_slot_key(&[5; 32]).unwrap();
    let new_slot = v(&lost.password_slot(handle).unwrap());
    assert_eq!(new_slot["kind"], 2);
}
