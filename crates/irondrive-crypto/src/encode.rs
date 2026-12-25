//! Byte encoding of signed and bound data (§4.9), and the 16-byte IDs.
//!
//! Every signed record and every `info` or associated-data string starts with
//! an ASCII label, followed by its fields in a fixed order:
//!
//! - IDs: 16 raw bytes (the UUID). An absent optional ID is 16 zero bytes,
//!   which no random v4 UUID can be.
//! - Integers: big-endian. Key versions and counts are `u32`, epochs and
//!   timestamps (Unix seconds) are `u64`, KEM IDs `u16`, kinds and algorithm
//!   IDs `u8`.
//! - Fixed-size fields (keys, hashes, seals of a known size): raw.
//! - Variable-size fields: a `u32` length, then the bytes.
//!
//! All labels are in [`labels`], so they can be reviewed in one place.

use alloc::string::String;
use alloc::vec::Vec;
use core::fmt;

use crate::{Error, Result};

/// Length of an ID in bytes.
pub const ID_LEN: usize = 16;

/// A 16-byte ID: a user, device, space, entry, version, slot and so on.
///
/// The server stores IDs as hyphenated UUID strings. Encoders use the 16 raw
/// bytes.
#[derive(Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord, Default)]
pub struct Id([u8; ID_LEN]);

impl Id {
    /// The all-zero ID, which stands for "none" in encoders.
    pub const NIL: Id = Id([0; ID_LEN]);

    /// An ID from its 16 bytes.
    pub const fn from_bytes(bytes: [u8; ID_LEN]) -> Self {
        Id(bytes)
    }

    /// An ID from a slice that must be exactly 16 bytes long.
    pub fn from_slice(bytes: &[u8]) -> Result<Self> {
        let bytes: [u8; ID_LEN] = bytes.try_into().map_err(|_| Error::Malformed)?;
        Ok(Id(bytes))
    }

    /// The 16 bytes.
    pub const fn as_bytes(&self) -> &[u8; ID_LEN] {
        &self.0
    }

    /// Whether this is [`Id::NIL`].
    pub fn is_nil(&self) -> bool {
        self.0 == [0; ID_LEN]
    }

    /// Parse a hyphenated UUID (`8-4-4-4-12` hex digits, either case).
    pub fn parse(text: &str) -> Result<Self> {
        let text = text.as_bytes();
        if text.len() != 36 {
            return Err(Error::Malformed);
        }
        let mut out = [0u8; ID_LEN];
        let mut digits = 0usize;
        let mut high = 0u8;
        for (i, &c) in text.iter().enumerate() {
            if matches!(i, 8 | 13 | 18 | 23) {
                if c != b'-' {
                    return Err(Error::Malformed);
                }
                continue;
            }
            let v = hex_value(c).ok_or(Error::Malformed)?;
            if digits.is_multiple_of(2) {
                high = v;
            } else {
                out[digits / 2] = (high << 4) | v;
            }
            digits += 1;
        }
        Ok(Id(out))
    }

    /// The hyphenated lowercase form the server stores.
    pub fn to_hyphenated(&self) -> String {
        let mut out = String::with_capacity(36);
        for (i, b) in self.0.iter().enumerate() {
            if matches!(i, 4 | 6 | 8 | 10) {
                out.push('-');
            }
            out.push(HEX[(b >> 4) as usize] as char);
            out.push(HEX[(b & 15) as usize] as char);
        }
        out
    }
}

impl fmt::Debug for Id {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "Id({})", self.to_hyphenated())
    }
}

impl fmt::Display for Id {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.to_hyphenated())
    }
}

const HEX: &[u8; 16] = b"0123456789abcdef";

fn hex_value(c: u8) -> Option<u8> {
    match c {
        b'0'..=b'9' => Some(c - b'0'),
        b'a'..=b'f' => Some(c - b'a' + 10),
        b'A'..=b'F' => Some(c - b'A' + 10),
        _ => None,
    }
}

/// Builds one encoded record or `info` string.
///
/// ```
/// # use irondrive_crypto::encode::{Encoder, labels};
/// # use irondrive_crypto::Id;
/// let user = Id::from_bytes([7; 16]);
/// let bytes = Encoder::new(labels::SLOT_DEVICE)
///     .id(&user)
///     .id(&Id::from_bytes([8; 16]))
///     .u32(1)
///     .finish();
/// assert_eq!(bytes.len(), labels::SLOT_DEVICE.len() + 16 + 16 + 4);
/// ```
#[derive(Clone, Debug)]
pub struct Encoder(Vec<u8>);

impl Encoder {
    /// Start a record with its label.
    pub fn new(label: &'static str) -> Self {
        debug_assert!(label.is_ascii());
        let mut buf = Vec::with_capacity(label.len() + 64);
        buf.extend_from_slice(label.as_bytes());
        Encoder(buf)
    }

    /// A 16-byte ID.
    pub fn id(mut self, id: &Id) -> Self {
        self.0.extend_from_slice(id.as_bytes());
        self
    }

    /// An optional ID: 16 zero bytes when absent.
    pub fn opt_id(self, id: Option<&Id>) -> Self {
        self.id(id.unwrap_or(&Id::NIL))
    }

    /// One byte.
    pub fn u8(mut self, value: u8) -> Self {
        self.0.push(value);
        self
    }

    /// A big-endian `u16`.
    pub fn u16(mut self, value: u16) -> Self {
        self.0.extend_from_slice(&value.to_be_bytes());
        self
    }

    /// A big-endian `u32`.
    pub fn u32(mut self, value: u32) -> Self {
        self.0.extend_from_slice(&value.to_be_bytes());
        self
    }

    /// A big-endian `u64`.
    pub fn u64(mut self, value: u64) -> Self {
        self.0.extend_from_slice(&value.to_be_bytes());
        self
    }

    /// A fixed-size field, written raw. Its size must follow from the record
    /// type (or from an algorithm ID written before it).
    pub fn fixed(mut self, bytes: &[u8]) -> Self {
        self.0.extend_from_slice(bytes);
        self
    }

    /// A variable-size field: a `u32` length, then the bytes.
    pub fn var(mut self, bytes: &[u8]) -> Result<Self> {
        let len = u32::try_from(bytes.len()).map_err(|_| Error::Malformed)?;
        self.0.extend_from_slice(&len.to_be_bytes());
        self.0.extend_from_slice(bytes);
        Ok(self)
    }

    /// The encoded bytes.
    pub fn finish(self) -> Vec<u8> {
        self.0
    }
}

/// Every label this crate uses: HKDF `info` strings, seal `info` labels
/// (§4.8), signed-record labels and hash-input labels.
pub mod labels {
    // HKDF info strings.
    /// Wrap key (§4.6).
    pub const WRAP: &str = "irondrive/v1/wrap";
    /// Content key (§4.5).
    pub const CONTENT: &str = "irondrive/v1/content";
    /// Metadata key (§4.5), and the label of the metadata associated data
    /// (§6.3).
    pub const META: &str = "irondrive/v1/meta";
    /// Key-commitment key (§4.5).
    pub const COMMIT: &str = "irondrive/v1/commit";
    /// Name encryption key (§6.1).
    pub const NAME: &str = "irondrive/v1/name";
    /// Folder name-MAC key (§6.2), and the label of the MAC input.
    pub const NAME_MAC: &str = "irondrive/v1/name-mac";
    /// Login key sent to the server, from the first half of the password
    /// KDF output (§11.3).
    pub const AUTH_KEY: &str = "irondrive/v1/auth-key";
    /// Password-slot key, from the second half of the password KDF output
    /// (§11.3).
    pub const PASSWORD_SLOT: &str = "irondrive/v1/password-slot";
    /// Recovery key v2 X-Wing seed (§11.1), followed by the user ID.
    pub const RECOVERY_KEM: &str = "irondrive/recovery/v2/kem";
    /// Recovery key v2 Ed25519 seed (§11.1), followed by the user ID.
    pub const RECOVERY_ED25519: &str = "irondrive/recovery/v2/ed25519";

    // Seal info labels (§4.8).
    /// Space envelope.
    pub const ENVELOPE: &str = "irondrive/v1/envelope";
    /// Group key.
    pub const GROUP_KEY: &str = "irondrive/v1/group-key";
    /// Device slot.
    pub const SLOT_DEVICE: &str = "irondrive/v1/slot/device";
    /// Recovery slot.
    pub const SLOT_RECOVERY: &str = "irondrive/v1/slot/recovery";
    /// Trusted-contact slot.
    pub const SLOT_CONTACT: &str = "irondrive/v1/slot/contact";
    /// Organisation slot.
    pub const SLOT_ORG: &str = "irondrive/v1/slot/org";
    /// Link seal.
    pub const LINK: &str = "irondrive/v1/link";

    // Signed records. No label in this group is a prefix of another.
    /// Signature over a seal and its info (§4.7).
    pub const SEAL_SIG: &str = "irondrive/v1/seal-sig";
    /// Public key bundle (§4.2).
    pub const BUNDLE: &str = "irondrive/v1/bundle";
    /// Continuity signature from the previous signing key (§4.2).
    pub const KEY_CONTINUITY: &str = "irondrive/v1/key-continuity";
    /// Slot row (§4.1).
    pub const ACCOUNT_SLOT: &str = "irondrive/v1/account-slot";
    /// Device certificate (§11.2).
    pub const DEVICE_CERT: &str = "irondrive/v1/device-cert";
    /// Space genesis record (§8.1).
    pub const GENESIS: &str = "irondrive/v1/genesis";
    /// Version authorship (§7.6).
    pub const VERSION: &str = "irondrive/v1/version";
    /// Rendition authorship (§16.1).
    pub const RENDITION: &str = "irondrive/v1/rendition";
    /// Trusted-contact record (§11.4).
    pub const CONTACT: &str = "irondrive/v1/contact";
    /// A contact accepting (§11.4).
    pub const ACCEPT_CONTACT: &str = "irondrive/v1/accept-contact";
    /// The server's challenge, signed with the recovery key's Ed25519 key
    /// when recovering (§11.1). The raw challenge is never signed.
    pub const RECOVERY_CHALLENGE: &str = "irondrive/v1/recovery-challenge";

    /// The signed-record labels, for the prefix check in the tests.
    pub const SIGNED: &[&str] = &[
        SEAL_SIG,
        BUNDLE,
        KEY_CONTINUITY,
        ACCOUNT_SLOT,
        DEVICE_CERT,
        GENESIS,
        VERSION,
        RENDITION,
        CONTACT,
        ACCEPT_CONTACT,
        RECOVERY_CHALLENGE,
    ];

    // Hash inputs.
    /// Safety code (§9).
    pub const SAFETY_CODE: &str = "irondrive/v1/safety-code";
    /// Safety code of an organisation escrow key (§9, §11.5).
    pub const ESCROW_CODE: &str = "irondrive/v1/escrow-code";
    /// Pairing commitment (§11.2).
    pub const PAIRING_COMMIT: &str = "irondrive/v1/pairing-commit";
    /// Pairing digits (§11.2).
    pub const PAIRING_CODE: &str = "irondrive/v1/pairing-code";
    /// Pairing QR code (§11.2).
    pub const PAIRING_QR: &str = "irondrive/v1/pairing-qr";

    /// The hash-input labels, for the prefix check in the tests.
    pub const HASHED: &[&str] = &[
        SAFETY_CODE,
        ESCROW_CODE,
        PAIRING_COMMIT,
        PAIRING_CODE,
        PAIRING_QR,
    ];
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ids_parse_and_print() {
        let text = "0f8fad5b-d9cb-469f-a165-70867728950e";
        let id = Id::parse(text).unwrap();
        assert_eq!(id.as_bytes()[0], 0x0f);
        assert_eq!(id.as_bytes()[15], 0x0e);
        assert_eq!(id.to_hyphenated(), text);
        assert_eq!(Id::parse(&text.to_uppercase()).unwrap(), id);
        for bad in [
            "",
            "0f8fad5bd9cb469fa16570867728950e",
            "0f8fad5b-d9cb-469f-a165-70867728950",
            "0f8fad5b-d9cb-469f-a165-70867728950e0",
            "0f8fad5b+d9cb-469f-a165-70867728950e",
            "0f8fad5b-d9cb-469f-a165-70867728950g",
        ] {
            assert_eq!(Id::parse(bad), Err(Error::Malformed), "{bad}");
        }
        assert!(Id::NIL.is_nil());
        assert!(!id.is_nil());
    }

    #[test]
    fn encoder_writes_fields_in_order() {
        let bytes = Encoder::new("x")
            .id(&Id::from_bytes([1; 16]))
            .opt_id(None)
            .u8(2)
            .u16(0x0304)
            .u32(5)
            .u64(6)
            .fixed(&[7, 7])
            .var(&[8, 8, 8])
            .unwrap()
            .finish();
        let mut want = std::vec![b'x'];
        want.extend_from_slice(&[1; 16]);
        want.extend_from_slice(&[0; 16]);
        want.extend_from_slice(&[2, 3, 4, 0, 0, 0, 5, 0, 0, 0, 0, 0, 0, 0, 6, 7, 7]);
        want.extend_from_slice(&[0, 0, 0, 3, 8, 8, 8]);
        assert_eq!(bytes, want);
    }

    #[test]
    fn signed_and_hashed_labels_are_prefix_free() {
        // Fields follow these labels, so no label may be a prefix of another:
        // otherwise one record (or hash input) could be read as another.
        let all: std::vec::Vec<&str> = labels::SIGNED
            .iter()
            .chain(labels::HASHED)
            .copied()
            .collect();
        for (i, a) in all.iter().enumerate() {
            for (j, b) in all.iter().enumerate() {
                if i != j {
                    assert!(!b.starts_with(a), "{a} is a prefix of {b}");
                }
            }
        }
    }
}
