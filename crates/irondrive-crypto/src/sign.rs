//! Signatures (§3.3).
//!
//! Every signature is stored as `sig_alg (1) ‖ signature`. `1` is Ed25519.
//! `2` (ML-DSA-65) and `3` (Ed25519 + ML-DSA-65, both must verify) are
//! reserved, and this version of the crate rejects them.
//!
//! With the `verify` feature alone, only [`VerifyingKey`] is here: the server
//! checks signatures but never makes them.

#[cfg(feature = "client")]
use ed25519_dalek::Signer;

#[cfg(feature = "client")]
use crate::keys::Key;
use crate::{Error, Result};

/// `sig_alg` of Ed25519.
pub const SIG_ALG_ED25519: u8 = 1;
/// Length of an Ed25519 public key.
pub const ED25519_PUBLIC_KEY_LEN: usize = 32;
/// Length of a stored signature: `sig_alg` plus 64 bytes.
pub const SIGNATURE_LEN: usize = 1 + 64;

/// An Ed25519 signing key, made from a 32-byte seed. The seed is wiped when
/// the key is dropped.
#[cfg(feature = "client")]
pub struct SigningKey(ed25519_dalek::SigningKey);

#[cfg(feature = "client")]
impl SigningKey {
    /// The signing key for a seed.
    pub fn from_seed(seed: &Key) -> Self {
        SigningKey(ed25519_dalek::SigningKey::from_bytes(seed.as_bytes()))
    }

    /// The public key.
    pub fn verifying_key(&self) -> VerifyingKey {
        VerifyingKey(self.0.verifying_key())
    }

    /// Sign `message`, returning `sig_alg ‖ signature`.
    pub fn sign(&self, message: &[u8]) -> [u8; SIGNATURE_LEN] {
        let signature = self.0.sign(message).to_bytes();
        let mut out = [0u8; SIGNATURE_LEN];
        out[0] = SIG_ALG_ED25519;
        out[1..].copy_from_slice(&signature);
        out
    }
}

/// A public signing key with its algorithm.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct VerifyingKey(ed25519_dalek::VerifyingKey);

impl VerifyingKey {
    /// A public key from its algorithm ID and bytes. Points that don't
    /// decode and small-order (weak) points are [`Error::InvalidKey`]: a weak
    /// key verifies forged signatures under lax rules, so it's refused when
    /// it's read, not only when it's used.
    pub fn from_bytes(sig_alg: u8, bytes: &[u8]) -> Result<Self> {
        if sig_alg != SIG_ALG_ED25519 {
            return Err(Error::UnsupportedSigAlg);
        }
        let bytes: [u8; ED25519_PUBLIC_KEY_LEN] =
            bytes.try_into().map_err(|_| Error::InvalidKey)?;
        let key = ed25519_dalek::VerifyingKey::from_bytes(&bytes).map_err(|_| Error::InvalidKey)?;
        if key.is_weak() {
            return Err(Error::InvalidKey);
        }
        Ok(VerifyingKey(key))
    }

    /// The algorithm ID.
    pub fn sig_alg(&self) -> u8 {
        SIG_ALG_ED25519
    }

    /// The 32 key bytes.
    pub fn to_bytes(&self) -> [u8; ED25519_PUBLIC_KEY_LEN] {
        self.0.to_bytes()
    }

    /// Check `signature` (`sig_alg ‖ signature`) over `message`. Uses strict
    /// verification: non-canonical and small-order values are refused.
    pub fn verify(&self, message: &[u8], signature: &[u8]) -> Result<()> {
        let (&alg, rest) = signature.split_first().ok_or(Error::Malformed)?;
        if alg != SIG_ALG_ED25519 {
            return Err(Error::UnsupportedSigAlg);
        }
        let bytes: [u8; 64] = rest.try_into().map_err(|_| Error::Malformed)?;
        let signature = ed25519_dalek::Signature::from_bytes(&bytes);
        self.0
            .verify_strict(message, &signature)
            .map_err(|_| Error::BadSignature)
    }
}

#[cfg(all(test, feature = "client"))]
mod tests {
    use super::*;

    #[test]
    fn rfc8032_test_1() {
        // RFC 8032 §7.1, TEST 1 (empty message).
        let seed = Key::from_bytes([
            0x9d, 0x61, 0xb1, 0x9d, 0xef, 0xfd, 0x5a, 0x60, 0xba, 0x84, 0x4a, 0xf4, 0x92, 0xec,
            0x2c, 0xc4, 0x44, 0x49, 0xc5, 0x69, 0x7b, 0x32, 0x69, 0x19, 0x70, 0x3b, 0xac, 0x03,
            0x1c, 0xae, 0x7f, 0x60,
        ]);
        let key = SigningKey::from_seed(&seed);
        assert_eq!(
            key.verifying_key().to_bytes()[..4],
            [0xd7, 0x5a, 0x98, 0x01]
        );
        let sig = key.sign(b"");
        assert_eq!(sig[0], SIG_ALG_ED25519);
        assert_eq!(sig[1..5], [0xe5, 0x56, 0x43, 0x00]);
        assert_eq!(sig[61..], [0x8e, 0x7a, 0x10, 0x0b]);
        key.verifying_key().verify(b"", &sig).unwrap();
    }

    #[test]
    fn verification_rejects_changes_and_unknown_algorithms() {
        let key = SigningKey::from_seed(&Key::from_bytes([5; 32]));
        let public = key.verifying_key();
        let sig = key.sign(b"message");
        public.verify(b"message", &sig).unwrap();
        assert_eq!(public.verify(b"messagf", &sig), Err(Error::BadSignature));
        let mut bad = sig;
        bad[10] ^= 1;
        assert_eq!(public.verify(b"message", &bad), Err(Error::BadSignature));
        for alg in [0u8, 2, 3, 255] {
            let mut other = sig;
            other[0] = alg;
            assert_eq!(
                public.verify(b"message", &other),
                Err(Error::UnsupportedSigAlg)
            );
        }
        assert_eq!(public.verify(b"message", &sig[..64]), Err(Error::Malformed));
        assert_eq!(public.verify(b"message", &[]), Err(Error::Malformed));
        assert_eq!(
            VerifyingKey::from_bytes(2, &public.to_bytes()),
            Err(Error::UnsupportedSigAlg)
        );
        assert_eq!(
            VerifyingKey::from_bytes(1, &[0; 31]),
            Err(Error::InvalidKey)
        );
        assert_eq!(
            VerifyingKey::from_bytes(1, &public.to_bytes()).unwrap(),
            public
        );
    }

    #[test]
    fn weak_keys_and_malleable_signatures_are_refused() {
        // The identity point: with R = identity and S = 0 it "verifies" any
        // message under cofactorless rules.
        let mut identity = [0u8; 32];
        identity[0] = 1;
        assert_eq!(
            VerifyingKey::from_bytes(1, &identity),
            Err(Error::InvalidKey)
        );
        // S + L (the group order) is the same signature under lax rules.
        let key = SigningKey::from_seed(&Key::from_bytes([5; 32]));
        let sig = key.sign(b"message");
        let mut s_plus_l = sig;
        let l: [u8; 32] = [
            0xed, 0xd3, 0xf5, 0x5c, 0x1a, 0x63, 0x12, 0x58, 0xd6, 0x9c, 0xf7, 0xa2, 0xde, 0xf9,
            0xde, 0x14, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
            0x00, 0x00, 0x00, 0x10,
        ];
        let mut carry = 0u16;
        for (byte, add) in s_plus_l[33..].iter_mut().zip(l) {
            let sum = u16::from(*byte) + u16::from(add) + carry;
            *byte = sum as u8;
            carry = sum >> 8;
        }
        assert_eq!(carry, 0);
        assert_eq!(
            key.verifying_key().verify(b"message", &s_plus_l),
            Err(Error::BadSignature)
        );
    }
}
