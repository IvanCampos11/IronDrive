//! Errors.
//!
//! Each error has a stable snake_case [`Error::code`], which the server puts
//! into API errors and the test vectors use for expected failures.

use core::fmt;

/// Result with this crate's [`Error`].
pub type Result<T, E = Error> = core::result::Result<T, E>;

/// Everything that can go wrong.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum Error {
    /// Unknown magic, format version, AEAD, flags or chunk shift, or a seal
    /// version, KDF or AEAD this crate doesn't know.
    UnsupportedFormat,
    /// A KEM other than X-Wing (`0x647a`). There's no classic-only mode.
    UnsupportedKem,
    /// A signature algorithm other than Ed25519 (`sig_alg = 1`).
    UnsupportedSigAlg,
    /// Wrong length or structure.
    Malformed,
    /// Authentication failed: a wrong key, or the data was changed.
    Decrypt,
    /// The key commitment in a file header doesn't match the key.
    Commitment,
    /// A signature doesn't verify.
    BadSignature,
    /// A public key that can't be used.
    InvalidKey,
    /// A file or folder name that isn't allowed (§6.1).
    InvalidName,
    /// Metadata that isn't canonical, or has missing or unknown fields (§6.3).
    InvalidMetadata,
    /// A recovery key with a typo: a character that isn't in the alphabet, the
    /// wrong length, or a failed checksum. Not the same as a wrong key.
    RecoveryKeyTypo,
    /// The stream ended before the last chunk, or before `size` bytes.
    Truncated,
    /// Data after the last chunk, or non-zero bytes after `size`.
    TrailingData,
    /// A field the server checks doesn't match what the request said (§5.5).
    Mismatch(Field),
    /// The operating system's random number generator failed.
    Random,
}

/// Which field didn't match in [`Error::Mismatch`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum Field {
    /// The entry ID in the header.
    EntryId,
    /// The version ID in the header.
    VersionId,
    /// The rendition flag.
    Rendition,
    /// The rendition ID (the child of the first chain record).
    RenditionId,
    /// The key chain.
    KeyChain,
    /// The encrypted metadata.
    Metadata,
    /// The blob length doesn't give a valid chunk layout.
    Layout,
    /// The blob length isn't the size declared when the upload started.
    Length,
    /// The SHA-256 of the blob.
    Digest,
}

impl Error {
    /// A stable snake_case code for API errors and test vectors.
    pub fn code(&self) -> &'static str {
        match self {
            Error::UnsupportedFormat => "unsupported_format",
            Error::UnsupportedKem => "unsupported_kem",
            Error::UnsupportedSigAlg => "unsupported_sig_alg",
            Error::Malformed => "malformed",
            Error::Decrypt => "decrypt_failed",
            Error::Commitment => "bad_commitment",
            Error::BadSignature => "bad_signature",
            Error::InvalidKey => "invalid_key",
            Error::InvalidName => "invalid_name",
            Error::InvalidMetadata => "invalid_metadata",
            Error::RecoveryKeyTypo => "recovery_key_typo",
            Error::Truncated => "truncated",
            Error::TrailingData => "trailing_data",
            Error::Mismatch(Field::EntryId) => "entry_id_mismatch",
            Error::Mismatch(Field::VersionId) => "version_id_mismatch",
            Error::Mismatch(Field::Rendition) => "rendition_mismatch",
            Error::Mismatch(Field::RenditionId) => "rendition_id_mismatch",
            Error::Mismatch(Field::KeyChain) => "key_chain_mismatch",
            Error::Mismatch(Field::Metadata) => "metadata_mismatch",
            Error::Mismatch(Field::Layout) => "invalid_layout",
            Error::Mismatch(Field::Length) => "length_mismatch",
            Error::Mismatch(Field::Digest) => "digest_mismatch",
            Error::Random => "random_failed",
        }
    }
}

impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let text = match self {
            Error::UnsupportedFormat => "unsupported format",
            Error::UnsupportedKem => "unsupported KEM",
            Error::UnsupportedSigAlg => "unsupported signature algorithm",
            Error::Malformed => "malformed data",
            Error::Decrypt => "decryption failed",
            Error::Commitment => "key commitment doesn't match",
            Error::BadSignature => "signature doesn't verify",
            Error::InvalidKey => "invalid public key",
            Error::InvalidName => "name not allowed",
            Error::InvalidMetadata => "invalid metadata",
            Error::RecoveryKeyTypo => "recovery key has a typo",
            Error::Truncated => "data ends too early",
            Error::TrailingData => "unexpected data at the end",
            Error::Mismatch(_) => "doesn't match the request",
            Error::Random => "random number generator failed",
        };
        f.write_str(text)?;
        if let Error::Mismatch(_) = self {
            write!(f, " ({})", self.code())?;
        }
        Ok(())
    }
}

impl core::error::Error for Error {}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::HashSet;

    #[test]
    fn codes_are_unique() {
        let all = [
            Error::UnsupportedFormat,
            Error::UnsupportedKem,
            Error::UnsupportedSigAlg,
            Error::Malformed,
            Error::Decrypt,
            Error::Commitment,
            Error::BadSignature,
            Error::InvalidKey,
            Error::InvalidName,
            Error::InvalidMetadata,
            Error::RecoveryKeyTypo,
            Error::Truncated,
            Error::TrailingData,
            Error::Mismatch(Field::EntryId),
            Error::Mismatch(Field::VersionId),
            Error::Mismatch(Field::Rendition),
            Error::Mismatch(Field::RenditionId),
            Error::Mismatch(Field::KeyChain),
            Error::Mismatch(Field::Metadata),
            Error::Mismatch(Field::Layout),
            Error::Mismatch(Field::Length),
            Error::Mismatch(Field::Digest),
            Error::Random,
        ];
        let codes: HashSet<_> = all.iter().map(Error::code).collect();
        assert_eq!(codes.len(), all.len());
    }
}
