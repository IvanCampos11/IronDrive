//! A second, independent implementation (hpke-rs with libcrux X-Wing) opens
//! the seals in our vectors, and we open seals it makes. Same KEM ID
//! (0x647a), KDF and AEAD, so no bytes may differ.

use hpke_rs::hpke_types::{AeadAlgorithm, KdfAlgorithm, KemAlgorithm};
use hpke_rs::{Hpke, HpkePrivateKey, HpkePublicKey, Mode};
use hpke_rs_libcrux::HpkeLibcrux;
use irondrive_crypto::seal::{self, KemSecretKey, SEAL_PREFIX_LEN};
use serde_json::Value;

const PREFIX: [u8; SEAL_PREFIX_LEN] = [2, 0x64, 0x7a, 0, 1, 0, 2];

fn hpke() -> Hpke<HpkeLibcrux> {
    Hpke::new(
        Mode::Base,
        KemAlgorithm::XWingDraft06,
        KdfAlgorithm::HkdfSha256,
        AeadAlgorithm::Aes256Gcm,
    )
}

fn hex(v: &Value) -> Vec<u8> {
    let s = v.as_str().expect("hex string");
    (0..s.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&s[i..i + 2], 16).unwrap())
        .collect()
}

fn kem_seed(name: &str) -> Vec<u8> {
    if name == "recovery" {
        let r: Value = serde_json::from_str(include_str!("../vectors/recovery.json")).unwrap();
        return hex(&r["keys"][0]["kem_seed"]);
    }
    let k: Value = serde_json::from_str(include_str!("../vectors/keys.json")).unwrap();
    hex(&k["identities"][name]["kem_seed"])
}

#[test]
fn libcrux_opens_our_seals() {
    let seals: Value = serde_json::from_str(include_str!("../vectors/seals.json")).unwrap();
    let mut n = 0;
    for s in seals["seals"].as_array().unwrap() {
        let bytes = hex(&s["seal"]);
        assert_eq!(bytes[..SEAL_PREFIX_LEN], PREFIX);
        let (enc, ct) = bytes[SEAL_PREFIX_LEN..].split_at(seal::ENC_LEN);
        let sk = HpkePrivateKey::new(kem_seed(s["recipient"].as_str().unwrap()));
        let pt = hpke()
            .open(enc, &sk, &hex(&s["info"]), b"", ct, None, None, None)
            .unwrap_or_else(|e| panic!("{}: {e:?}", s["purpose"]));
        assert_eq!(pt, hex(&s["plaintext"]), "{}", s["purpose"]);
        n += 1;
    }
    assert_eq!(n, 8);
}

#[test]
fn we_open_libcrux_seals() {
    let sk = KemSecretKey::generate().unwrap();
    let pk = HpkePublicKey::new(sk.public_key().to_bytes());
    let mut h = hpke();
    for (info, pt) in [
        (&b""[..], &b"x"[..]),
        (&b"irondrive/v1/slot/device"[..], &[7u8; 32][..]),
    ] {
        let (enc, ct) = h.seal(&pk, info, b"", pt, None, None, None).unwrap();
        let mut sealed = PREFIX.to_vec();
        sealed.extend_from_slice(&enc);
        sealed.extend_from_slice(&ct);
        assert_eq!(&seal::open(&sk, info, &sealed).unwrap()[..], pt);
        // And libcrux opens what we seal to the same key.
        let ours = seal::seal(sk.public_key(), info, pt).unwrap();
        let (enc, ct) = ours[SEAL_PREFIX_LEN..].split_at(seal::ENC_LEN);
        let back = hpke()
            .open(
                enc,
                &HpkePrivateKey::new(sk.seed().as_bytes().to_vec()),
                info,
                b"",
                ct,
                None,
                None,
                None,
            )
            .unwrap();
        assert_eq!(back, pt);
    }
}
