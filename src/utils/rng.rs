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
