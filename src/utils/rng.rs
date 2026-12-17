//! Randomness for keys, nonces, salts and tokens, read straight from the OS.

use rand::rand_core::UnwrapErr;
use rand::rngs::SysRng;
use rand::Rng;

/// The OS CSPRNG as an infallible RNG. Panics if the OS can't supply
/// randomness, which leaves nothing sensible to fall back to.
pub fn os_rng() -> UnwrapErr<SysRng> {
    UnwrapErr(SysRng)
}

/// Fill `buf` from the OS CSPRNG.
pub fn fill(buf: &mut [u8]) {
    os_rng().fill_bytes(buf);
}

/// `N` bytes from the OS CSPRNG.
pub fn random_array<const N: usize>() -> [u8; N] {
    let mut buf = [0u8; N];
    fill(&mut buf);
    buf
}

/// `len` bytes from the OS CSPRNG.
#[cfg(test)]
pub fn random_vec(len: usize) -> Vec<u8> {
    let mut buf = vec![0u8; len];
    fill(&mut buf);
    buf
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn random_array_has_requested_size_and_varies() {
        let a: [u8; 32] = random_array();
        let b: [u8; 32] = random_array();
        assert_ne!(a, b);
        assert_ne!(a, [0u8; 32]);
    }

    #[test]
    fn random_vec_has_requested_len() {
        assert_eq!(random_vec(0).len(), 0);
        let v = random_vec(1000);
        assert_eq!(v.len(), 1000);
        assert!(v.iter().any(|&b| b != 0));
    }
}
