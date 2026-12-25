//! The forgiving recovery key parser.
#![no_main]

use irondrive_crypto::recovery::{same_secret, RecoveryKey};
use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    let text = String::from_utf8_lossy(data);
    if let Ok(key) = RecoveryKey::parse(&text) {
        // Whatever parses prints back to the same key.
        let again = RecoveryKey::parse(&key.to_display()).unwrap();
        assert!(same_secret(&key, &again));
    }
});
