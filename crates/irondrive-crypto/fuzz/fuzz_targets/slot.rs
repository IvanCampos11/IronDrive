//! Slot rows: shape checks, encoding and signature checks on arbitrary rows.
#![no_main]

use std::sync::OnceLock;

use irondrive_crypto::sign::SigningKey;
use irondrive_crypto::slots::{SlotKind, SlotRecord};
use irondrive_crypto::{Id, Key};
use libfuzzer_sys::fuzz_target;

fn account() -> &'static SigningKey {
    static KEY: OnceLock<SigningKey> = OnceLock::new();
    KEY.get_or_init(|| SigningKey::from_seed(&Key::from_bytes([8; 32])))
}

fuzz_target!(|data: &[u8]| {
    if data.len() < 60 {
        return;
    }
    let Ok(kind) = SlotKind::from_u8(data[0] % 7) else {
        return;
    };
    let id = |at: usize| Id::from_slice(&data[at..at + 16]).unwrap();
    let rec = SlotRecord {
        slot_id: id(1),
        user_id: id(17),
        kind,
        ark_version: u32::from(data[33]),
        recipient_id: id(34),
        recipient_key_version: u32::from(data[50]),
        kem_id: u16::from_be_bytes([data[51], data[52]]),
        sealed_ark: data[60..].to_vec(),
        created_by_device: Id::from_bytes([data[53]; 16]),
    };
    let _ = rec.check_shape();
    let encoded = rec.encode().unwrap();
    assert!(encoded.len() > rec.sealed_ark.len());
    if let Ok(sig) = rec.sign(account()) {
        rec.verify(&account().verifying_key(), &sig).unwrap();
    }
    let _ = rec.verify(&account().verifying_key(), &data[..data.len().min(65)]);
});
