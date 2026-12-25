//! Record encoders: deterministic, and the length is what the layout says.
#![no_main]

use irondrive_crypto::encode::labels;
use irondrive_crypto::records::{
    contact_slot_info, envelope_info, ContactRecord, Genesis, Principal, RenditionRecord,
    VersionRecord,
};
use irondrive_crypto::Id;
use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    if data.len() < 128 {
        return;
    }
    let id = |at: usize| Id::from_slice(&data[at..at + 16]).unwrap();
    let u32_at =
        |at: usize| u32::from_be_bytes([data[at], data[at + 1], data[at + 2], data[at + 3]]);
    let u64_at = |at: usize| (u64::from(u32_at(at)) << 32) | u64::from(u32_at(at + 4));
    let principal = if data[0] & 1 == 0 {
        Principal::Account
    } else {
        Principal::Group
    };
    let env = envelope_info(&id(1), u64_at(17), principal, &id(25), u32_at(41));
    assert_eq!(env.len(), labels::ENVELOPE.len() + 45);
    assert_eq!(
        env,
        envelope_info(&id(1), u64_at(17), principal, &id(25), u32_at(41))
    );
    assert_eq!(
        contact_slot_info(&id(1), &id(17), u32_at(33), u32_at(37)).len(),
        labels::SLOT_CONTACT.len() + 40
    );
    let opt = |flag: u8, at: usize| (flag & 1 == 1).then(|| id(at));
    let v = VersionRecord {
        entry_id: id(1),
        version_id: id(17),
        previous_version_id: opt(data[0] >> 1, 33),
        ciphertext_sha256: data[49..81].try_into().unwrap(),
        meta_sha256: data[81..113].try_into().unwrap(),
        device_id: id(112),
        source_version_id: opt(data[0] >> 2, 96),
    };
    assert_eq!(v.encode().len(), labels::VERSION.len() + 144);
    let g = Genesis {
        space_id: id(1),
        owner_type: principal,
        owner_id: id(17),
        creator_id: id(33),
        creator_key_version: u32_at(49),
        created_at: u64_at(53),
    };
    assert_eq!(g.encode().len(), labels::GENESIS.len() + 61);
    let r = RenditionRecord {
        version_id: id(1),
        rendition_id: id(17),
        blob_sha256: data[33..65].try_into().unwrap(),
    };
    assert_eq!(r.encode().len(), labels::RENDITION.len() + 64);
    let c = ContactRecord {
        user_id: id(1),
        contact_id: id(17),
        contact_key_version: u32_at(33),
        wait_days: u32_at(37),
        created_at: u64_at(41),
    };
    assert_eq!(c.encode().len(), labels::CONTACT.len() + 48);
});
