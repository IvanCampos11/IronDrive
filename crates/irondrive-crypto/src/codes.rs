//! Safety codes (§9) and pairing codes (§11.2).
//!
//! Safety code: `h = SHA-512("irondrive/v1/safety-code" ‖ user_id ‖ sig_alg ‖
//! sig_pub ‖ kem_id ‖ kem_pub)`, shown as 12 groups of four digits where
//! group `i` is the big-endian `u32` of `h[4i .. 4i+4]` mod 10,000, plus a QR
//! code holding `01 ‖ user_id ‖ h[0 .. 32]`. Escrow keys use
//! `"irondrive/v1/escrow-code" ‖ kem_id ‖ kem_pub` and the escrow key ID in
//! the QR code.
//!
//! Pairing, with `keys = sig_alg ‖ sig_pub ‖ kem_id ‖ kem_pub` of the new
//! device and 32-byte random `R` (new device) and `N` (approving device):
//!
//! ```text
//! commitment = SHA-256("irondrive/v1/pairing-commit" ‖ keys ‖ R)
//! digits     = BE u32(SHA-256("irondrive/v1/pairing-code" ‖ keys ‖ R ‖ N)[0..4]) mod 1,000,000
//! qr         = 01 ‖ pairing_id ‖ SHA-256("irondrive/v1/pairing-qr" ‖ keys)
//! ```

use alloc::string::String;
use core::fmt::Write as _;

use sha2::{Digest, Sha256, Sha512};
use subtle::ConstantTimeEq;

use crate::encode::{labels, Encoder, Id};
use crate::records::PublicKeys;
use crate::seal::KemPublicKey;

/// Length of a QR payload: version byte, ID, 32 hash bytes.
pub const QR_PAYLOAD_LEN: usize = 1 + 16 + 32;
/// Version byte at the start of QR payloads.
pub const QR_VERSION: u8 = 1;
/// Length of the pairing secrets `R` and `N`.
pub const PAIRING_SECRET_LEN: usize = 32;

/// A safety code: the 64-byte hash behind the digits and the QR code.
#[derive(Clone, Copy, PartialEq, Eq)]
pub struct SafetyCode([u8; 64]);

impl core::fmt::Debug for SafetyCode {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        write!(f, "SafetyCode({})", self.to_display())
    }
}

/// The safety code of an account's public keys.
pub fn safety_code(user_id: &Id, keys: &PublicKeys) -> SafetyCode {
    let bytes = keys
        .encode_into(Encoder::new(labels::SAFETY_CODE).id(user_id))
        .finish();
    SafetyCode(Sha512::digest(bytes).into())
}

/// The safety code of an organisation escrow key.
pub fn escrow_code(kem: &KemPublicKey) -> SafetyCode {
    let bytes = Encoder::new(labels::ESCROW_CODE)
        .u16(kem.kem_id())
        .fixed(&kem.to_bytes())
        .finish();
    SafetyCode(Sha512::digest(bytes).into())
}

impl SafetyCode {
    /// The hash.
    pub fn hash(&self) -> &[u8; 64] {
        &self.0
    }

    /// The 12 groups, each 0 to 9999.
    pub fn groups(&self) -> [u16; 12] {
        let mut out = [0u16; 12];
        for (i, group) in out.iter_mut().enumerate() {
            let word = u32::from_be_bytes([
                self.0[4 * i],
                self.0[4 * i + 1],
                self.0[4 * i + 2],
                self.0[4 * i + 3],
            ]);
            *group = (word % 10_000) as u16;
        }
        out
    }

    /// The digits as shown: `"0123 4567 …"`, 12 groups of four separated by
    /// spaces.
    pub fn to_display(&self) -> String {
        let mut out = String::with_capacity(12 * 5);
        for (i, g) in self.groups().iter().enumerate() {
            if i > 0 {
                out.push(' ');
            }
            let _ = write!(out, "{g:04}");
        }
        out
    }

    /// The QR payload: `01 ‖ id ‖ h[0..32]`. `id` is the user ID, or the
    /// escrow key ID for an escrow code.
    pub fn qr_payload(&self, id: &Id) -> [u8; QR_PAYLOAD_LEN] {
        qr(id, &self.0[..32])
    }

    /// Whether a scanned QR payload matches this code and ID.
    pub fn matches_qr(&self, id: &Id, scanned: &[u8]) -> bool {
        self.qr_payload(id)[..].ct_eq(scanned).into()
    }
}

/// The pairing commitment the new device posts first.
pub fn pairing_commitment(keys: &PublicKeys, r: &[u8; PAIRING_SECRET_LEN]) -> [u8; 32] {
    let bytes = Encoder::new(labels::PAIRING_COMMIT)
        .fixed(&keys.to_bytes())
        .fixed(r)
        .finish();
    Sha256::digest(bytes).into()
}

/// Whether revealed keys and `R` match a commitment.
pub fn check_pairing_commitment(
    commitment: &[u8],
    keys: &PublicKeys,
    r: &[u8; PAIRING_SECRET_LEN],
) -> bool {
    pairing_commitment(keys, r)[..].ct_eq(commitment).into()
}

/// The six pairing digits, 0 to 999,999. Show them zero-padded with
/// [`format_pairing_digits`].
pub fn pairing_digits(
    keys: &PublicKeys,
    r: &[u8; PAIRING_SECRET_LEN],
    n: &[u8; PAIRING_SECRET_LEN],
) -> u32 {
    let bytes = Encoder::new(labels::PAIRING_CODE)
        .fixed(&keys.to_bytes())
        .fixed(r)
        .fixed(n)
        .finish();
    let h = Sha256::digest(bytes);
    u32::from_be_bytes([h[0], h[1], h[2], h[3]]) % 1_000_000
}

/// Six digits, zero-padded.
pub fn format_pairing_digits(digits: u32) -> String {
    let mut out = String::with_capacity(6);
    let _ = write!(out, "{:06}", digits % 1_000_000);
    out
}

/// The QR payload the new device shows: `01 ‖ pairing_id ‖
/// SHA-256("irondrive/v1/pairing-qr" ‖ keys)`.
pub fn pairing_qr_payload(pairing_id: &Id, keys: &PublicKeys) -> [u8; QR_PAYLOAD_LEN] {
    let bytes = Encoder::new(labels::PAIRING_QR)
        .fixed(&keys.to_bytes())
        .finish();
    qr(pairing_id, &Sha256::digest(bytes))
}

/// Whether the keys a new device revealed match the QR code that was scanned
/// from its screen.
pub fn check_pairing_qr(scanned: &[u8], pairing_id: &Id, keys: &PublicKeys) -> bool {
    pairing_qr_payload(pairing_id, keys)[..]
        .ct_eq(scanned)
        .into()
}

fn qr(id: &Id, hash: &[u8]) -> [u8; QR_PAYLOAD_LEN] {
    let mut out = [0u8; QR_PAYLOAD_LEN];
    out[0] = QR_VERSION;
    out[1..17].copy_from_slice(id.as_bytes());
    out[17..].copy_from_slice(&hash[..32]);
    out
}

#[cfg(all(test, feature = "client"))]
mod tests {
    use super::*;
    use crate::keys::Key;
    use crate::records::tests::sample_keys;
    use crate::seal::KemSecretKey;
    use crate::sign::SigningKey;

    #[test]
    fn safety_codes_cover_every_key() {
        let user = Id::from_bytes([1; 16]);
        let keys = sample_keys();
        let code = safety_code(&user, &keys);
        let shown = code.to_display();
        assert_eq!(shown.len(), 12 * 4 + 11);
        assert!(code.groups().iter().all(|&g| g < 10_000));
        let mut other_sig = keys.clone();
        other_sig.sig = SigningKey::from_seed(&Key::from_bytes([9; 32])).verifying_key();
        let mut other_kem = keys.clone();
        other_kem.kem = KemSecretKey::from_seed(Key::from_bytes([9; 32]))
            .unwrap()
            .public_key()
            .clone();
        assert_ne!(safety_code(&user, &other_sig), code);
        assert_ne!(safety_code(&user, &other_kem), code);
        assert_ne!(safety_code(&Id::from_bytes([2; 16]), &keys), code);
        assert_ne!(escrow_code(&keys.kem), code);
        let qr = code.qr_payload(&user);
        assert!(code.matches_qr(&user, &qr));
        assert!(!code.matches_qr(&Id::from_bytes([2; 16]), &qr));
        assert!(!code.matches_qr(&user, &qr[..48]));
    }

    #[test]
    fn group_digits() {
        let mut h = [0u8; 64];
        h[..4].copy_from_slice(&123_456_789u32.to_be_bytes());
        let code = SafetyCode(h);
        assert_eq!(code.groups()[0], 6789);
        assert!(code.to_display().starts_with("6789 0000 "));
    }

    #[test]
    fn pairing_codes() {
        let keys = sample_keys();
        let r = [3u8; 32];
        let n = [4u8; 32];
        let c = pairing_commitment(&keys, &r);
        assert!(check_pairing_commitment(&c, &keys, &r));
        assert!(!check_pairing_commitment(&c, &keys, &[5; 32]));
        let d = pairing_digits(&keys, &r, &n);
        assert!(d < 1_000_000);
        assert_ne!(d, pairing_digits(&keys, &r, &[5; 32]));
        assert_eq!(format_pairing_digits(42), "000042");
        let id = Id::from_bytes([6; 16]);
        let qr = pairing_qr_payload(&id, &keys);
        assert!(check_pairing_qr(&qr, &id, &keys));
        let mut other = keys.clone();
        other.sig = SigningKey::from_seed(&Key::from_bytes([9; 32])).verifying_key();
        assert!(!check_pairing_qr(&qr, &id, &other));
    }
}
