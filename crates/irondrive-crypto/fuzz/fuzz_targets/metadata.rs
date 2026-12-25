//! The strict metadata parser, and decryption of arbitrary enc_meta.
#![no_main]

use irondrive_crypto::meta::{decrypt_metadata, Metadata};
use irondrive_crypto::{Id, Key};
use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    let rendition = data.first().is_some_and(|b| b & 1 == 1);
    if let Ok(meta) = Metadata::from_json(data, rendition) {
        // Canonical: what parses writes back to the same bytes.
        assert_eq!(meta.to_json().unwrap(), data);
    }
    let id = Id::from_bytes([1; 16]);
    assert!(decrypt_metadata(&Key::from_bytes([2; 32]), &id, &id, data, rendition).is_err());
});
