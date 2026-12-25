//! Seal parsing and opening with a real key: nothing but a real seal opens.
#![no_main]

use std::sync::OnceLock;

use irondrive_crypto::seal::{open, open_key, KemSecretKey, SealParts};
use irondrive_crypto::Key;
use libfuzzer_sys::fuzz_target;

fn recipient() -> &'static KemSecretKey {
    static KEY: OnceLock<KemSecretKey> = OnceLock::new();
    KEY.get_or_init(|| KemSecretKey::from_seed(Key::from_bytes([7; 32])).unwrap())
}

fuzz_target!(|data: &[u8]| {
    let _ = SealParts::parse(data);
    let split = data
        .first()
        .map_or(0, |&b| usize::from(b) % 64)
        .min(data.len());
    let (info, seal) = data.split_at(split);
    assert!(open(recipient(), info, seal).is_err());
    assert!(open_key(recipient(), info, seal).is_err());
});
