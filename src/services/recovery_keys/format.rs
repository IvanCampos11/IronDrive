//! How a recovery key looks on paper.
//!
//! 28 random bytes plus a 2-byte checksum, written as 48 Crockford base32
//! characters in 12 groups of four: `7K3Q-M2XD-...`. The checksum catches
//! typos before any key is tried, so "typo" and "wrong key" give different
//! messages. Reading is forgiving: case, spaces and dashes don't matter, and
//! O/I/L are read as 0/1/1.

use sha2::{Digest, Sha256};
use zeroize::Zeroizing;

use crate::errors::AppError;
use crate::services::key_crypto::RECOVERY_SECRET_LEN;

const ALPHABET: &[u8; 32] = b"0123456789ABCDEFGHJKMNPQRSTVWXYZ";
const CHECK_LEN: usize = 2;
const RAW_LEN: usize = RECOVERY_SECRET_LEN + CHECK_LEN; // 30 bytes = 48 chars
const CHARS: usize = RAW_LEN * 8 / 5;
const GROUP: usize = 4;
const CHECK_DOMAIN: &[u8] = b"irondrive recovery key";

/// The secret part of a recovery key. Zeroized on drop.
pub struct RecoveryKey(Zeroizing<[u8; RECOVERY_SECRET_LEN]>);

impl RecoveryKey {
    pub fn generate() -> Self {
        Self(Zeroizing::new(crate::utils::rng::random_array()))
    }

    pub fn secret(&self) -> &[u8; RECOVERY_SECRET_LEN] {
        &self.0
    }

    /// The printable form, e.g. `7K3Q-M2XD-...` (12 groups).
    pub fn to_display(&self) -> Zeroizing<String> {
        let mut raw = Zeroizing::new([0u8; RAW_LEN]);
        raw[..RECOVERY_SECRET_LEN].copy_from_slice(self.0.as_ref());
        raw[RECOVERY_SECRET_LEN..].copy_from_slice(&checksum(&self.0));
        let chars = Zeroizing::new(encode(&raw));
        let mut out = Zeroizing::new(String::with_capacity(CHARS + CHARS / GROUP));
        for (i, c) in chars.chars().enumerate() {
            if i > 0 && i % GROUP == 0 {
                out.push('-');
            }
            out.push(c);
        }
        out
    }

    /// Read a key as typed. A malformed key or a failed checksum is a
    /// validation error ("check for typos"), not a wrong key.
    pub fn parse(text: &str) -> Result<Self, AppError> {
        let typo = || {
            AppError::Validation(
                "That doesn't look like a recovery key. Check it for typos.".into(),
            )
        };
        let mut values = Zeroizing::new(Vec::with_capacity(CHARS));
        for c in text.chars() {
            if c.is_whitespace() || c == '-' {
                continue;
            }
            values.push(value_of(c).ok_or_else(typo)?);
        }
        if values.len() != CHARS {
            return Err(typo());
        }
        let raw = decode(&values);
        let (secret, check) = raw.split_at(RECOVERY_SECRET_LEN);
        let secret: [u8; RECOVERY_SECRET_LEN] = secret.try_into().map_err(|_| typo())?;
        let secret = Zeroizing::new(secret);
        if checksum(&secret) != check {
            return Err(typo());
        }
        Ok(Self(secret))
    }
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

/// 5 bytes → 8 characters, for a length that is a multiple of 5.
fn encode(raw: &[u8; RAW_LEN]) -> String {
    let mut out = String::with_capacity(CHARS);
    for block in raw.chunks(5) {
        let mut n = 0u64;
        for &b in block {
            n = (n << 8) | b as u64;
        }
        for i in (0..8).rev() {
            out.push(ALPHABET[((n >> (i * 5)) & 31) as usize] as char);
        }
    }
    out
}

fn decode(values: &[u8]) -> Zeroizing<Vec<u8>> {
    let mut out = Zeroizing::new(Vec::with_capacity(RAW_LEN));
    for block in values.chunks(8) {
        let mut n = 0u64;
        for &v in block {
            n = (n << 5) | v as u64;
        }
        for i in (0..5).rev() {
            out.push((n >> (i * 8)) as u8);
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn display_round_trips() {
        let key = RecoveryKey::generate();
        let shown = key.to_display();
        assert_eq!(shown.len(), 48 + 11);
        assert_eq!(shown.split('-').count(), 12);
        assert!(shown.split('-').all(|g| g.len() == 4));
        let back = RecoveryKey::parse(&shown).unwrap();
        assert_eq!(back.secret(), key.secret());
    }

    #[test]
    fn reading_is_forgiving_about_case_spacing_and_lookalikes() {
        let key = RecoveryKey::generate();
        let shown = key.to_display().to_string();
        let sloppy = shown.replace('-', " ").to_lowercase();
        assert_eq!(RecoveryKey::parse(&sloppy).unwrap().secret(), key.secret());
        let lookalikes = shown.replace('0', "O").replace('1', "l");
        assert_eq!(
            RecoveryKey::parse(&lookalikes).unwrap().secret(),
            key.secret()
        );
    }

    #[test]
    fn typos_are_caught_by_the_checksum() {
        // A fixed key keeps the test deterministic (a 16-bit checksum misses
        // about one random typo in 65536).
        let shown = RecoveryKey(Zeroizing::new([0x5a; RECOVERY_SECRET_LEN]))
            .to_display()
            .to_string();
        for i in (0..shown.len()).filter(|&i| shown.as_bytes()[i] != b'-') {
            let mut bytes = shown.clone().into_bytes();
            bytes[i] = if bytes[i] == b'A' { b'B' } else { b'A' };
            let typo = String::from_utf8(bytes).unwrap();
            assert!(
                matches!(RecoveryKey::parse(&typo), Err(AppError::Validation(_))),
                "typo at {i} not caught"
            );
        }
        let too_long = format!("{shown}X");
        for bad in ["", "ABCD", &shown[..shown.len() - 1], too_long.as_str()] {
            assert!(RecoveryKey::parse(bad).is_err(), "{bad}");
        }
        assert!(RecoveryKey::parse(&shown.replace(shown.chars().next().unwrap(), "U")).is_err());
    }
}
