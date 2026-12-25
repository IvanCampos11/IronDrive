//! Randomness.
//!
//! Normal builds take every random byte from the operating system
//! (`getrandom`; `crypto.getRandomValues` in browsers). HPKE wants an RNG
//! object for the 64 bytes of X-Wing encapsulation randomness, so seals draw
//! those bytes first and hand them over through [`FixedRng`]. That keeps one
//! code path for normal seals and for the fixed-randomness seals the test
//! vectors use.

use core::convert::Infallible;

use rand_core::{TryCryptoRng, TryRng};

use crate::{Error, Result};

/// Fill `buf` from the operating system's generator.
pub(crate) fn fill(buf: &mut [u8]) -> Result<()> {
    getrandom::fill(buf).map_err(|_| Error::Random)
}

/// Random bytes that aren't secret on their own (salts, nonces, seeds that
/// are published).
pub(crate) fn array<const N: usize>() -> Result<[u8; N]> {
    let mut out = [0u8; N];
    fill(&mut out)?;
    Ok(out)
}

/// An RNG that hands out exactly the bytes it was given, then zeros.
///
/// [`FixedRng::finish`] fails if anything asked for more bytes than there
/// were, so a caller never uses output made from the zeros.
pub(crate) struct FixedRng<'a> {
    bytes: &'a [u8],
    pos: usize,
    overdrawn: bool,
}

impl<'a> FixedRng<'a> {
    pub(crate) fn new(bytes: &'a [u8]) -> Self {
        FixedRng {
            bytes,
            pos: 0,
            overdrawn: false,
        }
    }

    /// `Ok` if exactly all the bytes were used.
    pub(crate) fn finish(&self) -> Result<()> {
        if self.overdrawn || self.pos != self.bytes.len() {
            return Err(Error::Random);
        }
        Ok(())
    }

    fn take(&mut self, dst: &mut [u8]) {
        let left = self.bytes.len() - self.pos;
        if dst.len() > left {
            self.overdrawn = true;
            dst.fill(0);
            self.pos = self.bytes.len();
            return;
        }
        dst.copy_from_slice(&self.bytes[self.pos..self.pos + dst.len()]);
        self.pos += dst.len();
    }
}

impl TryRng for FixedRng<'_> {
    type Error = Infallible;

    fn try_next_u32(&mut self) -> core::result::Result<u32, Infallible> {
        let mut b = [0u8; 4];
        self.take(&mut b);
        Ok(u32::from_le_bytes(b))
    }

    fn try_next_u64(&mut self) -> core::result::Result<u64, Infallible> {
        let mut b = [0u8; 8];
        self.take(&mut b);
        Ok(u64::from_le_bytes(b))
    }

    fn try_fill_bytes(&mut self, dst: &mut [u8]) -> core::result::Result<(), Infallible> {
        self.take(dst);
        Ok(())
    }
}

impl TryCryptoRng for FixedRng<'_> {}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn fixed_rng_hands_out_its_bytes_once() {
        let bytes = [1u8, 2, 3, 4, 5, 6];
        let mut rng = FixedRng::new(&bytes);
        let mut a = [0u8; 4];
        rng.try_fill_bytes(&mut a).unwrap();
        assert_eq!(a, [1, 2, 3, 4]);
        assert_eq!(rng.finish(), Err(Error::Random));
        let mut b = [0u8; 2];
        rng.try_fill_bytes(&mut b).unwrap();
        assert_eq!(b, [5, 6]);
        assert_eq!(rng.finish(), Ok(()));
        let mut c = [9u8; 1];
        rng.try_fill_bytes(&mut c).unwrap();
        assert_eq!(c, [0]);
        assert_eq!(rng.finish(), Err(Error::Random));
    }

    #[test]
    fn os_randomness_works() {
        let a: [u8; 32] = array().unwrap();
        let b: [u8; 32] = array().unwrap();
        assert_ne!(a, b);
    }
}
