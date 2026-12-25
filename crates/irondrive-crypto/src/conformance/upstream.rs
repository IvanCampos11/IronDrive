//! Upstream vectors: X-Wing, the concrete hybrid KEM draft, HPKE-PQ and
//! RFC 9180. They check the `hpke` crate's X-Wing and key schedule through
//! this crate's own code paths where there is one.

use alloc::vec;
use alloc::vec::Vec;

use hpke::aead::{Aead, AesGcm256, ChaCha20Poly1305};
use hpke::kdf::{HkdfSha256, Kdf, KdfShake256};
use hpke::kem::{X25519HkdfSha256, XWing};
use hpke::{Deserializable, Kem, OpModeR, OpModeS, Serializable};
use serde_json::Value;

use super::{arr, ensure, hex, num, ok, same, Check};
use crate::keys::Key;
use crate::rng::FixedRng;
use crate::seal::{self, KemPublicKey, KemSecretKey, KEM_XWING};

/// X-Wing: seed → public key, encapsulation with fixed randomness,
/// decapsulation, all through `seal`'s X-Wing types.
pub(super) fn xwing(file: &Value) -> Check<usize> {
    let mut n = 0;
    for v in arr(file, "vectors")? {
        kem_case(
            &hex(v, "sk")?,
            &hex(v, "pk")?,
            &hex(v, "eseed")?,
            &hex(v, "ct")?,
            &hex(v, "ss")?,
        )?;
        n += 1;
    }
    Ok(n)
}

/// The MLKEM768-X25519 vectors of the concrete hybrid KEMs draft.
pub(super) fn hybrid(file: &Value) -> Check<usize> {
    let mut n = 0;
    for v in arr(file, "vectors")? {
        kem_case(
            &hex(v, "decapsulation_key")?,
            &hex(v, "encapsulation_key")?,
            &hex(v, "randomness")?,
            &hex(v, "ciphertext")?,
            &hex(v, "shared_secret")?,
        )?;
        n += 1;
    }
    Ok(n)
}

fn kem_case(sk: &[u8], pk: &[u8], eseed: &[u8], ct: &[u8], ss: &[u8]) -> Check {
    let secret = ok(
        "seed",
        KemSecretKey::from_seed(ok("seed", Key::from_slice(sk))?),
    )?;
    same("public key", &secret.public_key().to_bytes(), pk)?;
    let public = ok("public key", KemPublicKey::from_bytes(KEM_XWING, pk))?;
    let eseed: [u8; 64] = eseed.try_into().map_err(|_| "eseed length")?;
    let (got_ss, got_ct) = ok(
        "encapsulate",
        seal::xwing_encapsulate_derand(&public, &eseed),
    )?;
    same("ciphertext", &got_ct, ct)?;
    same("shared secret", &got_ss, ss)?;
    same(
        "decapsulated",
        &ok("decapsulate", seal::xwing_decapsulate(&secret, ct))?,
        ss,
    )
}

/// HPKE with X-Wing from draft-ietf-hpke-pq (ChaCha20-Poly1305, with
/// HKDF-SHA256 and SHAKE256).
pub(super) fn hpke_pq(file: &Value) -> Check<usize> {
    let mut n = 0;
    for v in arr(file, "vectors")? {
        ensure!(num(v, "kem_id")? == u64::from(KEM_XWING), "not X-Wing");
        n += match (num(v, "kdf_id")?, num(v, "aead_id")?) {
            (1, 3) => hpke_case::<ChaCha20Poly1305, HkdfSha256, XWing>(v)?,
            (0x11, 3) => hpke_case::<ChaCha20Poly1305, KdfShake256, XWing>(v)?,
            other => return Err(alloc::format!("unexpected suite {other:?}")),
        };
    }
    ensure!(n > 0, "no vectors");
    Ok(n)
}

/// RFC 9180 base mode, DHKEM(X25519), HKDF-SHA256, AES-256-GCM: the key
/// schedule and AEAD that seal v2 uses, with a classic KEM.
pub(super) fn rfc9180(file: &Value) -> Check<usize> {
    let mut n = 0;
    for v in arr(file, "vectors")? {
        n += hpke_case::<AesGcm256, HkdfSha256, X25519HkdfSha256>(v)?;
    }
    ensure!(n > 0, "no vectors");
    Ok(n)
}

/// One HPKE vector: DeriveKeyPair, encapsulation with `ikmE` as the
/// randomness, every encryption in order, every export, and the receiver.
fn hpke_case<A: Aead, K: Kdf, M: Kem>(v: &Value) -> Check<usize> {
    ensure!(num(v, "mode")? == 0, "not base mode");
    let (sk, pk) = M::derive_keypair(&hex(v, "ikmR")?);
    // Compare as keys: X25519 private keys serialise clamped, the RFC lists
    // the bytes before clamping.
    let given = M::PrivateKey::from_bytes(&hex(v, "skRm")?).map_err(|_| "skRm")?;
    same("skRm", &sk.to_bytes(), &given.to_bytes())?;
    same("pkRm", &pk.to_bytes(), &hex(v, "pkRm")?)?;
    let info = hex(v, "info")?;
    let ikm_e = hex(v, "ikmE")?;
    let mut rng = FixedRng::new(&ikm_e);
    let (enc, mut sender) =
        hpke::setup_sender_with_rng::<A, K, M>(&OpModeS::Base, &pk, &info, &mut rng)
            .map_err(|e| alloc::format!("setup_sender: {e:?}"))?;
    ensure!(
        rng.finish().is_ok(),
        "encapsulation didn't use exactly ikmE"
    );
    same("enc", &enc.to_bytes(), &hex(v, "enc")?)?;
    let enc = M::EncappedKey::from_bytes(&enc.to_bytes()).map_err(|_| "enc")?;
    let mut receiver = hpke::setup_receiver::<A, K, M>(&OpModeR::Base, &sk, &enc, &info)
        .map_err(|e| alloc::format!("setup_receiver: {e:?}"))?;
    let mut n = 3;
    for e in arr(v, "encryptions")? {
        let (aad, pt, ct) = (hex(e, "aad")?, hex(e, "pt")?, hex(e, "ct")?);
        let got = sender.seal(&pt, &aad).map_err(|_| "seal")?;
        same("ciphertext", &got, &ct)?;
        let back = receiver.open(&ct, &aad).map_err(|_| "open")?;
        same("plaintext", &back, &pt)?;
        n += 1;
    }
    for e in arr(v, "exports")? {
        let mut out: Vec<u8> = vec![0; num(e, "L")? as usize];
        receiver
            .export(&hex(e, "exporter_context")?, &mut out)
            .map_err(|_| "export")?;
        same("exported value", &out, &hex(e, "exported_value")?)?;
        n += 1;
    }
    Ok(n)
}
