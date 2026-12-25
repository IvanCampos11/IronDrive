//! Things clients read from the server before any key check: UUID text,
//! X-Wing and Ed25519 public keys, signatures and wraps. Nothing may panic,
//! accepted keys must encode back to the same bytes, and random bytes must
//! never open as a wrap.

#![no_main]

use irondrive_crypto::seal::{KemPublicKey, KEM_PUBLIC_KEY_LEN, KEM_XWING};
use irondrive_crypto::sign::{VerifyingKey, SIG_ALG_ED25519};
use irondrive_crypto::wrap::{unwrap, WrapContext, WrapKind};
use irondrive_crypto::{Id, Key};
use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    if let Ok(text) = std::str::from_utf8(data) {
        if let Ok(id) = Id::parse(text) {
            assert_eq!(Id::parse(&id.to_hyphenated()), Ok(id));
        }
    }
    let Some((&selector, rest)) = data.split_first() else {
        return;
    };
    if let Ok(kem) = KemPublicKey::from_bytes(KEM_XWING, rest) {
        assert_eq!(rest.len(), KEM_PUBLIC_KEY_LEN);
        assert_eq!(kem.to_bytes(), rest);
    }
    if rest.len() >= 32 {
        let (key, sig_and_msg) = rest.split_at(32);
        if let Ok(public) = VerifyingKey::from_bytes(SIG_ALG_ED25519, key) {
            assert_eq!(&public.to_bytes()[..], key);
            let (sig, msg) = sig_and_msg.split_at(sig_and_msg.len().min(65));
            let _ = public.verify(msg, sig);
        }
    }
    let ctx = WrapContext {
        kind: WrapKind::from_u8(selector % 6 + 1).unwrap(),
        child_id: Id::from_bytes([1; 16]),
        child_key_version: u32::from(selector),
        parent_id: Id::from_bytes([2; 16]),
        parent_key_version: 0,
    };
    assert!(unwrap(&Key::from_bytes([3; 32]), rest, &ctx).is_err());
});
