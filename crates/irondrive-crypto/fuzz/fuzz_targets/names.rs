//! Name checks, and decryption of arbitrary enc_name.
#![no_main]

use irondrive_crypto::names::{check_name, decrypt_name, normalize_name, NameContext};
use irondrive_crypto::{Id, Key};
use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    if let Ok(text) = std::str::from_utf8(data) {
        if let Ok(nfc) = normalize_name(text) {
            check_name(&nfc).unwrap();
            assert_eq!(normalize_name(&nfc).unwrap(), nfc);
        }
    }
    let ctx = NameContext {
        entry_id: Id::from_bytes([1; 16]),
        parent_id: Id::from_bytes([2; 16]),
        parent_key_version: 3,
    };
    assert!(decrypt_name(&Key::from_bytes([4; 32]), &ctx, data).is_err());
});
