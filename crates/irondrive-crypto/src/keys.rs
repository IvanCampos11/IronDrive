//! Symmetric keys.

use core::fmt;

use subtle::{Choice, ConstantTimeEq};
use zeroize::{Zeroize, ZeroizeOnDrop};

use crate::{rng, Error, Result};

/// Length of every symmetric key and seed in this crate.
pub const KEY_LEN: usize = 32;

/// A 32-byte secret: an account root key, a node or version key, a seed, a
/// derived key. Wiped when dropped. Comparisons are constant time, and
/// `Debug` never prints the bytes.
#[derive(Clone)]
pub struct Key([u8; KEY_LEN]);

impl Key {
    /// A new random key from the operating system's generator.
    pub fn generate() -> Result<Self> {
        let mut key = Key([0; KEY_LEN]);
        rng::fill(&mut key.0)?;
        Ok(key)
    }

    /// A key from its bytes. Wipe the caller's copy if it's no longer needed.
    pub const fn from_bytes(bytes: [u8; KEY_LEN]) -> Self {
        Key(bytes)
    }

    /// A key from a slice that must be exactly 32 bytes long.
    pub fn from_slice(bytes: &[u8]) -> Result<Self> {
        let mut key = Key([0; KEY_LEN]);
        if bytes.len() != KEY_LEN {
            return Err(Error::Malformed);
        }
        key.0.copy_from_slice(bytes);
        Ok(key)
    }

    /// The raw bytes, for storing the key wrapped or sealed.
    pub fn as_bytes(&self) -> &[u8; KEY_LEN] {
        &self.0
    }
}

impl Drop for Key {
    fn drop(&mut self) {
        self.0.zeroize();
    }
}

impl ZeroizeOnDrop for Key {}

impl ConstantTimeEq for Key {
    fn ct_eq(&self, other: &Self) -> Choice {
        self.0[..].ct_eq(&other.0[..])
    }
}

impl PartialEq for Key {
    fn eq(&self, other: &Self) -> bool {
        self.ct_eq(other).into()
    }
}

impl Eq for Key {}

impl fmt::Debug for Key {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("Key(..)")
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::format;

    #[test]
    fn keys_compare_and_hide_their_bytes() {
        let a = Key::from_bytes([1; KEY_LEN]);
        let b = Key::from_slice(&[1; KEY_LEN]).unwrap();
        assert_eq!(a, b);
        assert_ne!(a, Key::from_bytes([2; KEY_LEN]));
        assert_eq!(format!("{a:?}"), "Key(..)");
        assert_eq!(Key::from_slice(&[1; 31]), Err(Error::Malformed));
        assert_ne!(Key::generate().unwrap(), Key::generate().unwrap());
    }
}
