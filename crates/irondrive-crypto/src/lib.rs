//! Formats and cryptography for IronDrive end-to-end encryption.
//!
//! This crate implements the constructions in `docs/design/e2ee.md`. Every
//! client (the browser through WASM, the desktop app natively) and the server
//! use it, so they all read and write the same bytes.
//!
//! Features:
//!
//! - `verify`: IDs, encoders, `IDE1` header and layout parsing (§5) and the
//!   commit checks (§5.5), public keys, signature checks, slot shapes and
//!   pairing commitments. Needs no keys. This is all the server uses.
//! - `client` (default): keys, wraps (§4.6), seals (§4.7), slots (§4.1),
//!   recovery keys (§11.1), safety and pairing codes (§9, §11.2), names
//!   (§6.1, §6.2), metadata (§6.3), the record encoders (§4.9), and the
//!   `IDE1` writer and reader.
//! - `strength`: the password strength rule (§11.3), with `zxcvbn`.
//! - `hazmat`: variants that take fixed salts, nonces, seeds and
//!   encapsulation randomness. Test vectors need them. Never enable it in a
//!   client build. A build without debug assertions (any release build)
//!   refuses to compile with it, unless RUSTFLAGS has
//!   `--cfg irondrive_hazmat` (the release test jobs in CI) or it's a
//!   cargo-fuzz build.
//!
//! Secrets are wiped from memory when they're dropped, comparisons of
//! secret values are constant time, and there is no `unsafe` code.

#![no_std]
#![forbid(unsafe_code)]

// Fixed randomness must never reach a build that's shipped to users.
#[cfg(all(
    feature = "hazmat",
    not(any(debug_assertions, fuzzing, irondrive_hazmat))
))]
compile_error!(
    "the `hazmat` feature is for tests and vectors only; optimised builds \
     need RUSTFLAGS=\"--cfg irondrive_hazmat\" to show it's on purpose"
);

extern crate alloc;
#[cfg(test)]
extern crate std;

pub mod check;
pub mod encode;
pub mod error;
pub mod format;

// With `verify` alone these hold only the public parts: public keys,
// signature checks, record encoders, slot shapes and pairing commitments.
#[cfg(feature = "verify")]
pub mod codes;
#[cfg(feature = "verify")]
pub mod records;
#[cfg(feature = "verify")]
pub mod seal;
#[cfg(feature = "verify")]
pub mod sign;
#[cfg(feature = "verify")]
pub mod slots;
#[cfg(feature = "verify")]
pub mod wrap;

#[cfg(feature = "client")]
pub mod account;
#[cfg(feature = "hazmat")]
pub mod conformance;
#[cfg(feature = "client")]
pub mod kdf;
#[cfg(feature = "client")]
pub mod keys;
#[cfg(feature = "client")]
pub mod meta;
#[cfg(feature = "client")]
pub mod names;
#[cfg(feature = "client")]
pub mod recovery;
#[cfg(feature = "client")]
mod rng;
#[cfg(feature = "strength")]
pub mod strength;

pub use encode::Id;
pub use error::{Error, Result};
#[cfg(feature = "client")]
pub use keys::Key;
