//! Recovery keys, version 2 (§11.1).
//!
//! The paper format is the #118 one: 28 random bytes plus a 2-byte checksum
//! (`SHA-256("irondrive recovery key" ‖ secret)[0..2]`), written as 48
//! Crockford base32 characters in 12 groups of four. Reading is forgiving:
//! case, spaces and dashes don't matter, and O/I/L read as 0/1/1.
//!
//! What's new for E2EE accounts: the key is made on the client, and the
//! server only stores public keys derived from it:
//!
//! ```text
//! kem seed     = HKDF(secret, salt = row salt, "irondrive/recovery/v2/kem" ‖ user_id)
//! ed25519 seed = HKDF(secret, salt = row salt, "irondrive/recovery/v2/ed25519" ‖ user_id)
//! ```
//!
//! "Check my recovery key" derives the public keys and compares them.

use alloc::string::String;
use alloc::vec::Vec;

use sha2::{Digest, Sha256};
use subtle::ConstantTimeEq;
use zeroize::{Zeroize, Zeroizing};

use crate::encode::{labels, Id};
use crate::kdf::hkdf;
use crate::records::{PublicKeys, RecoveryChallenge};
use crate::seal::KemSecretKey;
use crate::sign::{SigningKey, VerifyingKey, SIGNATURE_LEN};
use crate::{rng, Error, Result};

/// Random bytes in a recovery key (224 bits).
pub const RECOVERY_SECRET_LEN: usize = 28;
/// Length of the row salt.
pub const RECOVERY_SALT_LEN: usize = 16;
/// The `recovery_keys.version` of these keys.
pub const RECOVERY_VERSION: u32 = 2;

const ALPHABET: &[u8; 32] = b"0123456789ABCDEFGHJKMNPQRSTVWXYZ";
const CHECK_LEN: usize = 2;
const RAW_LEN: usize = RECOVERY_SECRET_LEN + CHECK_LEN; // 30 bytes = 48 characters
const CHARS: usize = RAW_LEN * 8 / 5;
const GROUP: usize = 4;
const CHECK_DOMAIN: &[u8] = b"irondrive recovery key";

/// The secret part of a recovery key. Wiped when dropped.
pub struct RecoveryKey(Zeroizing<[u8; RECOVERY_SECRET_LEN]>);

/// The keys a recovery key gives for one account.
pub struct RecoveryKeys {
    /// Opens the recovery slot.
    pub kem: KemSecretKey,
    /// Signs the server's challenge when recovering.
    pub signing: SigningKey,
}

impl RecoveryKeys {
    /// The public keys the server stores (`public_key`, `signing_public_key`).
    pub fn public_keys(&self) -> PublicKeys {
        PublicKeys {
            sig: self.signing.verifying_key(),
            kem: self.kem.public_key().clone(),
        }
    }

    /// Sign the server's recovery challenge (§11.1). Only this record is ever
    /// signed with the recovery key, never the challenge bytes alone.
    pub fn sign_challenge(&self, challenge: &RecoveryChallenge) -> [u8; SIGNATURE_LEN] {
        self.signing.sign(&challenge.encode())
    }
}

/// Check a recovery challenge signature against the stored
/// `signing_public_key`. The server runs this.
pub fn verify_challenge(
    signing_public_key: &VerifyingKey,
    challenge: &RecoveryChallenge,
    signature: &[u8],
) -> Result<()> {
    signing_public_key.verify(&challenge.encode(), signature)
}

impl RecoveryKey {
    /// A new random recovery key.
    pub fn generate() -> Result<Self> {
        let mut secret = Zeroizing::new([0u8; RECOVERY_SECRET_LEN]);
        rng::fill(secret.as_mut())?;
        Ok(RecoveryKey(secret))
    }

    /// A recovery key from its secret bytes.
    pub fn from_secret(secret: [u8; RECOVERY_SECRET_LEN]) -> Self {
        RecoveryKey(Zeroizing::new(secret))
    }

    /// The secret bytes.
    pub fn secret(&self) -> &[u8; RECOVERY_SECRET_LEN] {
        &self.0
    }

    /// The printable form, `7K3Q-M2XD-…` (12 groups of four).
    pub fn to_display(&self) -> Zeroizing<String> {
        let mut raw = Zeroizing::new([0u8; RAW_LEN]);
        raw[..RECOVERY_SECRET_LEN].copy_from_slice(self.0.as_ref());
        raw[RECOVERY_SECRET_LEN..].copy_from_slice(&checksum(&self.0));
        let mut out = Zeroizing::new(String::with_capacity(CHARS + CHARS / GROUP));
        let mut written = 0usize;
        for block in raw.chunks(5) {
            let mut n = 0u64;
            for &b in block {
                n = (n << 8) | u64::from(b);
            }
            for i in (0..8).rev() {
                if written > 0 && written.is_multiple_of(GROUP) {
                    out.push('-');
                }
                out.push(ALPHABET[((n >> (i * 5)) & 31) as usize] as char);
                written += 1;
            }
            n.zeroize();
        }
        out
    }

    /// Read a key as typed. A wrong length, a character outside the alphabet
    /// or a failed checksum is [`Error::RecoveryKeyTypo`] ("check for typos"),
    /// which is different from a key that doesn't open anything.
    pub fn parse(text: &str) -> Result<Self> {
        let mut values = Zeroizing::new(Vec::with_capacity(CHARS));
        for c in text.chars() {
            if c.is_whitespace() || c == '-' {
                continue;
            }
            if values.len() == CHARS {
                return Err(Error::RecoveryKeyTypo);
            }
            values.push(value_of(c).ok_or(Error::RecoveryKeyTypo)?);
        }
        if values.len() != CHARS {
            return Err(Error::RecoveryKeyTypo);
        }
        let mut raw = Zeroizing::new([0u8; RAW_LEN]);
        for (block, out) in values.chunks(8).zip(raw.chunks_mut(5)) {
            let mut n = 0u64;
            for &v in block {
                n = (n << 5) | u64::from(v);
            }
            for (i, byte) in out.iter_mut().enumerate() {
                *byte = (n >> ((4 - i) * 8)) as u8;
            }
            n.zeroize();
        }
        let mut secret = Zeroizing::new([0u8; RECOVERY_SECRET_LEN]);
        secret.copy_from_slice(&raw[..RECOVERY_SECRET_LEN]);
        let ok = checksum(&secret)[..].ct_eq(&raw[RECOVERY_SECRET_LEN..]);
        if !bool::from(ok) {
            return Err(Error::RecoveryKeyTypo);
        }
        Ok(RecoveryKey(secret))
    }

    /// The keys for one account and row salt.
    pub fn derive(&self, user_id: &Id, salt: &[u8]) -> Result<RecoveryKeys> {
        if salt.len() != RECOVERY_SALT_LEN {
            return Err(Error::Malformed);
        }
        let kem_seed = hkdf(
            self.0.as_ref(),
            salt,
            &[labels::RECOVERY_KEM.as_bytes(), user_id.as_bytes()],
        );
        let ed_seed = hkdf(
            self.0.as_ref(),
            salt,
            &[labels::RECOVERY_ED25519.as_bytes(), user_id.as_bytes()],
        );
        Ok(RecoveryKeys {
            kem: KemSecretKey::from_seed(kem_seed)?,
            signing: SigningKey::from_seed(&ed_seed),
        })
    }

    /// "Check my recovery key": whether this key gives `stored`.
    pub fn matches(&self, user_id: &Id, salt: &[u8], stored: &PublicKeys) -> Result<bool> {
        Ok(self.derive(user_id, salt)?.public_keys() == *stored)
    }
}

/// A new random row salt.
pub fn new_salt() -> Result<[u8; RECOVERY_SALT_LEN]> {
    rng::array()
}

/// Whether two recovery-key seeds are the same, in constant time. Used by
/// tests and fuzzing.
pub fn same_secret(a: &RecoveryKey, b: &RecoveryKey) -> bool {
    a.0[..].ct_eq(&b.0[..]).into()
}

fn checksum(secret: &[u8; RECOVERY_SECRET_LEN]) -> [u8; CHECK_LEN] {
    let digest = Sha256::new()
        .chain_update(CHECK_DOMAIN)
        .chain_update(secret)
        .finalize();
    [digest[0], digest[1]]
}

fn value_of(c: char) -> Option<u8> {
    let c = match c.to_ascii_uppercase() {
        'O' => '0',
        'I' | 'L' => '1',
        c => c,
    };
    ALPHABET
        .iter()
        .position(|&a| a as char == c)
        .map(|p| p as u8)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::string::ToString;

    #[test]
    fn display_round_trips_and_matches_the_118_layout() {
        let key = RecoveryKey::generate().unwrap();
        let shown = key.to_display();
        assert_eq!(shown.len(), 48 + 11);
        assert_eq!(shown.split('-').count(), 12);
        assert!(shown.split('-').all(|g| g.len() == 4));
        let back = RecoveryKey::parse(&shown).unwrap();
        assert!(same_secret(&back, &key));
        // All zero bytes: at least the first 44 characters are '0'.
        let zero = RecoveryKey::from_secret([0; RECOVERY_SECRET_LEN]).to_display();
        assert!(zero.starts_with("0000-0000-0000-0000-0000-0000-0000-0000-0000-0000-000"));
    }

    #[test]
    fn reading_is_forgiving_but_catches_typos() {
        let key = RecoveryKey::from_secret([0x5a; RECOVERY_SECRET_LEN]);
        let shown = key.to_display().to_string();
        let sloppy = shown.replace('-', " ").to_lowercase();
        assert!(same_secret(&RecoveryKey::parse(&sloppy).unwrap(), &key));
        let lookalikes = shown.replace('0', "O").replace('1', "l");
        assert!(same_secret(&RecoveryKey::parse(&lookalikes).unwrap(), &key));
        for i in (0..shown.len()).filter(|&i| shown.as_bytes()[i] != b'-') {
            let mut bytes = shown.clone().into_bytes();
            bytes[i] = if bytes[i] == b'A' { b'B' } else { b'A' };
            let typo = std::string::String::from_utf8(bytes).unwrap();
            assert!(
                matches!(RecoveryKey::parse(&typo), Err(Error::RecoveryKeyTypo)),
                "typo at {i} not caught"
            );
        }
        let too_long = std::format!("{shown}X");
        for bad in [
            "",
            "ABCD",
            &shown[..shown.len() - 1],
            too_long.as_str(),
            "U",
        ] {
            assert!(
                matches!(RecoveryKey::parse(bad), Err(Error::RecoveryKeyTypo)),
                "{bad}"
            );
        }
    }

    #[test]
    fn challenges_are_signed_as_records() {
        let key = RecoveryKey::from_secret([7; RECOVERY_SECRET_LEN]);
        let user = Id::from_bytes([1; 16]);
        let keys = key.derive(&user, &[2; RECOVERY_SALT_LEN]).unwrap();
        let challenge = RecoveryChallenge {
            user_id: user,
            recovery_id: Id::from_bytes([3; 16]),
            challenge: [4; 32],
        };
        let sig = keys.sign_challenge(&challenge);
        let public = keys.public_keys().sig;
        verify_challenge(&public, &challenge, &sig).unwrap();
        let other = RecoveryChallenge {
            challenge: [5; 32],
            ..challenge
        };
        assert_eq!(
            verify_challenge(&public, &other, &sig),
            Err(Error::BadSignature)
        );
        // A signature over the raw challenge isn't accepted.
        let raw = keys.signing.sign(&challenge.challenge);
        assert_eq!(
            verify_challenge(&public, &challenge, &raw),
            Err(Error::BadSignature)
        );
    }

    #[test]
    fn derived_keys_depend_on_user_and_salt() {
        let key = RecoveryKey::from_secret([7; RECOVERY_SECRET_LEN]);
        let user = Id::from_bytes([1; 16]);
        let salt = [2u8; RECOVERY_SALT_LEN];
        let keys = key.derive(&user, &salt).unwrap().public_keys();
        assert!(key.matches(&user, &salt, &keys).unwrap());
        assert!(!key.matches(&Id::from_bytes([3; 16]), &salt, &keys).unwrap());
        assert!(!key.matches(&user, &[4; RECOVERY_SALT_LEN], &keys).unwrap());
        let other = RecoveryKey::from_secret([8; RECOVERY_SECRET_LEN]);
        assert!(!other.matches(&user, &salt, &keys).unwrap());
        assert!(matches!(key.derive(&user, &[0; 8]), Err(Error::Malformed)));
    }
}
