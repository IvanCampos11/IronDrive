//! The `IDE1` file format (§5).
//!
//! ```text
//! offset  size  field
//!      0     4  magic "IDE1"
//!      4     1  format version, 1
//!      5     1  AEAD ID, 1 = AES-256-GCM
//!      6     1  chunk shift s, 16..=24 (plaintext chunk = 2^s bytes)
//!      7     1  flags: bit 0 = rendition, other bits 0
//!      8     4  header length H, 114..=65536
//!     12    16  entry ID
//!     28    16  version ID (for a rendition: the file version it belongs to)
//!     44    32  nonce seed
//!     76     2  key chain length K (117 bytes per record, at most 64 records)
//!     78     K  key chain
//!   78+K     4  metadata length M, 32..=16384
//!   82+K     M  encrypted metadata
//!   H−32    32  HMAC-SHA256(commitment key, header[0 .. H−32])
//! ```
//!
//! In v1 the header has no other fields, so `H = 114 + K + M` exactly.
//!
//! Chunks: `nonce_i = u64(i) ‖ 00 00 00 ‖ last_i`, associated data
//! `SHA-256(header[0 .. H])`, AES-256-GCM under the content key (§4.5).
//! Every chunk but the last holds exactly 2^s bytes; the last holds 0 to
//! 2^s. Chunk `i` starts at `H + i·(2^s + 16)`.
//!
//! [`header`], [`chain`] and [`layout`] need no keys, so the server can use
//! them. [`writer`] and [`reader`] are for clients.

pub mod chain;
pub mod header;
pub mod layout;
#[cfg(feature = "client")]
pub mod reader;
#[cfg(feature = "client")]
pub mod writer;

#[cfg(all(test, feature = "client"))]
pub(crate) mod tests;

/// The magic number.
pub const MAGIC: [u8; 4] = *b"IDE1";
/// The format version this crate reads and writes.
pub const FORMAT_VERSION: u8 = 1;
/// AEAD ID of AES-256-GCM.
pub const AEAD_AES_256_GCM: u8 = 1;
/// Smallest chunk shift (64 KiB chunks).
pub const MIN_CHUNK_SHIFT: u8 = 16;
/// Largest chunk shift (16 MiB chunks).
pub const MAX_CHUNK_SHIFT: u8 = 24;
/// The chunk shift writers use (1 MiB chunks).
pub const DEFAULT_CHUNK_SHIFT: u8 = 20;
/// Flag bit: the blob is a thumbnail or preview (§16.1).
pub const FLAG_RENDITION: u8 = 1;
/// Length of the fixed part of a header: everything but the key chain and
/// the metadata.
pub const MIN_HEADER_LEN: usize = 114;
/// Largest allowed `H`.
pub const MAX_HEADER_LEN: usize = 65_536;
/// Most records in a key chain.
pub const MAX_CHAIN_RECORDS: usize = 64;
/// Smallest encrypted metadata: its 16-byte salt and the 16-byte tag (§6.3).
pub const MIN_ENC_META_LEN: usize = 32;
/// Largest encrypted metadata.
pub const MAX_ENC_META_LEN: usize = 16 * 1024;
/// Length of the nonce seed.
pub const NONCE_SEED_LEN: usize = 32;
/// Length of the key commitment.
pub const COMMITMENT_LEN: usize = 32;
/// Length of an AES-GCM tag, which every stored chunk adds.
pub const TAG_LEN: usize = 16;
/// The prefix a reader needs to learn `H`.
pub const PREFIX_LEN: usize = 12;

const _: () = assert!(
    MIN_HEADER_LEN + MAX_CHAIN_RECORDS * chain::CHAIN_RECORD_LEN + MAX_ENC_META_LEN
        <= MAX_HEADER_LEN
);
