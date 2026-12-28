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

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

#[test]
fn a_library_made_in_one_vault_opens_in_another() {
    use sha2::{Digest, Sha256};

    let (mut vault, state) = account(&[3; 32]);
    let lib = v(&vault.new_library().unwrap());
    let lib_id = lib["id"].as_str().unwrap();
    let folder = v(&vault.new_folder(lib_id, "Docs").unwrap());
    let data = b"hello";
    let up = v(&vault
        .prepare_upload(
            &json!({
                "parent_id": folder["id"], "name": "a.txt", "size": data.len(), "mtime": 1_700_000_000_000u64,
                "mime": "text/plain", "sha256": hex(&Sha256::digest(data)), "path": ["Docs"],
            })
            .to_string(),
        )
        .unwrap());
    let header = b64::decode(up["header"].as_str().unwrap()).unwrap();
    let sig = vault
        .sign_version(
            &json!({
                "entry_id": up["entry_id"], "version_id": up["version_id"],
                "ciphertext_sha256": hex(&[9; 32]), "enc_meta": up["enc_meta"],
            })
            .to_string(),
        )
        .unwrap();
    assert!(b64::decode(&sig).is_some());

    // What the server would send back.
    let library = json!({
        "id": lib_id, "epoch": 1,
        "root_keys": [{ "epoch": 1, "ark_version": 1, "record": lib["root_key"] }],
    });
    let folder_entry = json!({
        "id": folder["id"], "parent_id": lib_id, "kind": "folder", "etag": "r1",
        "enc_name": folder["enc_name"], "name_key_version": folder["name_key_version"],
        "name_mac": folder["name_mac"], "keys": [{ "key_version": 1, "record": folder["key"] }],
    });
    let version = json!({
        "id": up["version_id"], "key_record": up["key_record"], "enc_meta": up["enc_meta"], "size": 600,
    });
    let file_entry = json!({
        "id": up["entry_id"], "parent_id": folder["id"], "kind": "file", "etag": up["version_id"],
        "enc_name": up["name"]["enc_name"], "name_key_version": up["name"]["name_key_version"],
        "name_mac": up["name"]["name_mac"], "keys": [{ "key_version": 1, "record": up["file_key"] }],
        "version": version,
    });

    let mut other = Vault::new();
    let handle = other.add_slot_key(&[3; 32]).unwrap();
    other
        .open_with_password(handle, &state.to_string())
        .unwrap();
    assert_eq!(
        v(&other.open_library(&library.to_string()).unwrap())["epoch"],
        1
    );
    let listed = v(&other
        .open_entries(&json!([folder_entry]).to_string())
        .unwrap());
    assert_eq!(listed[0]["name"], "Docs");
    let listed = v(&other
        .open_entries(&json!([file_entry]).to_string())
        .unwrap());
    assert_eq!(listed[0]["name"], "a.txt");
    assert_eq!(listed[0]["size"], 5);
    assert_eq!(listed[0]["mime"], "text/plain");

    let opened = v(&other
        .open_version(&file_entry.to_string(), &version.to_string(), &header)
        .unwrap());
    assert_eq!(opened["content_key"], up["content_key"]);
    assert_eq!(opened["header_hash"], up["header_hash"]);
    assert_eq!(opened["metadata"]["name"], "a.txt");
    assert_eq!(opened["chunk_size"], 1 << 20);
    let resumed = v(&other
        .resume_upload(
            &json!({
                "entry_id": up["entry_id"], "version_id": up["version_id"],
                "header": up["header"], "key_record": up["key_record"],
            })
            .to_string(),
        )
        .unwrap());
    assert_eq!(resumed["content_key"], up["content_key"]);

    // Renaming in the same folder seals the name with the same MAC.
    let renamed = v(&other
        .seal_name(
            up["entry_id"].as_str().unwrap(),
            folder["id"].as_str().unwrap(),
            "a.txt",
        )
        .unwrap());
    assert_eq!(renamed["name_mac"], up["name"]["name_mac"]);
    // A move wraps the same key again under the new folder.
    let moved = other
        .move_key(folder["id"].as_str().unwrap(), lib_id)
        .unwrap();
    assert!(b64::decode(&moved).is_some_and(|r| r.len() == 117));
    // A copy names its source and wraps the same version key.
    let copy = v(&other
        .copy_version(
            &json!({ "target_id": up["entry_id"], "source_entry": file_entry, "source_version": json!({
                "id": up["version_id"], "key_record": up["key_record"], "enc_meta": up["enc_meta"],
                "sha256": hex(&[9; 32]),
            }) })
            .to_string(),
        )
        .unwrap());
    assert_eq!(copy["source_version_id"], up["version_id"]);
}
