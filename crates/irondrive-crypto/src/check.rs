//! What the server checks on every commit, without keys (§5.5).
//!
//! - Magic, version, AEAD, flags and chunk shift are known, `H` is in range,
//!   and the key chain is well formed ([`Header::parse`]).
//! - The entry and version IDs match the request.
//! - Content: the first record wraps this version under this entry's file
//!   key. Rendition: the flag is set, the first record wraps the rendition
//!   named in the request under this version, and the second record equals
//!   the version's stored wrap.
//! - The metadata bytes equal the `enc_meta` sent with the commit.
//! - The length is exactly the size declared when the upload started, and a
//!   valid chunk layout. The checker counts the bytes itself; nothing the
//!   client says about sizes is taken on trust.
//! - SHA-256 of the whole blob equals the `Content-Digest`.
//!
//! The server still has to compare the chain records with the wraps in the
//! database and check that the file key version is fresh (§4.4); the
//! returned [`CheckedBlob`] carries the parsed header for that. It can't
//! check that chunks decrypt.

use alloc::vec::Vec;

use sha2::{Digest, Sha256};

use crate::encode::Id;
use crate::error::Field;
use crate::format::chain::ChainRecord;
use crate::format::header::Header;
use crate::format::PREFIX_LEN;
use crate::{Error, Result};

/// Which kind of blob a commit says it is.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum BlobKind<'a> {
    /// The content of a file version.
    Content,
    /// A thumbnail or preview of a version.
    Rendition {
        /// The version's stored kind 1 wrap, as a chain record.
        version_wrap: &'a ChainRecord,
        /// The rendition ID in the request.
        rendition_id: Id,
    },
}

/// What the commit request says about the blob.
#[derive(Clone, Copy, Debug)]
pub struct Expected<'a> {
    /// The entry.
    pub entry_id: Id,
    /// The version (for a rendition, the version it belongs to).
    pub version_id: Id,
    /// Content or rendition.
    pub kind: BlobKind<'a>,
    /// The `enc_meta` sent with the commit.
    pub enc_meta: &'a [u8],
    /// The ciphertext size the client declared when it started the upload
    /// (quota was reserved for it, §7.1).
    pub declared_len: u64,
    /// The SHA-256 from `Content-Digest`.
    pub content_digest: [u8; 32],
}

/// A blob that passed every keyless check.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CheckedBlob {
    /// The parsed header, for the database comparisons.
    pub header: Header,
    /// Blob length in bytes.
    pub len: u64,
    /// Number of chunks.
    pub chunks: u64,
    /// SHA-256 of the blob (equal to the `Content-Digest`).
    pub sha256: [u8; 32],
}

/// Compare a parsed header with the request.
pub fn check_header(header: &Header, expected: &Expected<'_>) -> Result<()> {
    if header.entry_id() != &expected.entry_id {
        return Err(Error::Mismatch(Field::EntryId));
    }
    if header.version_id() != &expected.version_id {
        return Err(Error::Mismatch(Field::VersionId));
    }
    match (expected.kind, header.is_rendition()) {
        (BlobKind::Content, false) => {}
        (
            BlobKind::Rendition {
                version_wrap,
                rendition_id,
            },
            true,
        ) => {
            if header.rendition_id() != Some(&rendition_id) {
                return Err(Error::Mismatch(Field::RenditionId));
            }
            if header.chain().get(1) != Some(version_wrap) {
                return Err(Error::Mismatch(Field::KeyChain));
            }
        }
        _ => return Err(Error::Mismatch(Field::Rendition)),
    }
    if header.enc_meta() != expected.enc_meta {
        return Err(Error::Mismatch(Field::Metadata));
    }
    Ok(())
}

/// Checks a blob as it streams in: hashes everything, keeps only the header
/// (at most 64 KiB), so memory stays bounded whatever the client sends.
#[derive(Clone)]
pub struct BlobChecker {
    hasher: Sha256,
    len: u64,
    limit: Option<u64>,
    head: Vec<u8>,
    header: Option<Header>,
}

impl Default for BlobChecker {
    fn default() -> Self {
        BlobChecker {
            hasher: Sha256::new(),
            len: 0,
            limit: None,
            head: Vec::new(),
            header: None,
        }
    }
}

impl core::fmt::Debug for BlobChecker {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("BlobChecker")
            .field("len", &self.len)
            .field("header", &self.header.is_some())
            .finish()
    }
}

impl BlobChecker {
    /// A checker for one blob.
    pub fn new() -> Self {
        Self::default()
    }

    /// A checker that fails as soon as more than `max_len` bytes arrive, so
    /// an upload can be cut off at its declared size.
    pub fn with_limit(max_len: u64) -> Self {
        BlobChecker {
            limit: Some(max_len),
            ..Self::default()
        }
    }

    /// Feed the next bytes. Fails as soon as the header is known to be bad,
    /// or the limit is passed.
    pub fn update(&mut self, data: &[u8]) -> Result<()> {
        let len = self
            .len
            .checked_add(data.len() as u64)
            .ok_or(Error::Mismatch(Field::Length))?;
        if self.limit.is_some_and(|max| len > max) {
            return Err(Error::Mismatch(Field::Length));
        }
        self.hasher.update(data);
        self.len = len;
        let mut rest = data;
        while self.header.is_none() {
            let need = if self.head.len() < PREFIX_LEN {
                PREFIX_LEN
            } else {
                Header::header_len(&self.head)?
            };
            if self.head.len() >= need {
                self.header = Some(Header::parse(&self.head)?);
                self.head = Vec::new();
                break;
            }
            if rest.is_empty() {
                break;
            }
            let take = (need - self.head.len()).min(rest.len());
            self.head.extend_from_slice(&rest[..take]);
            rest = &rest[take..];
        }
        Ok(())
    }

    /// Finish with what the request says.
    pub fn finish(self, expected: &Expected<'_>) -> Result<CheckedBlob> {
        if self.len != expected.declared_len {
            return Err(Error::Mismatch(Field::Length));
        }
        let sha256: [u8; 32] = self.hasher.finalize().into();
        if sha256 != expected.content_digest {
            return Err(Error::Mismatch(Field::Digest));
        }
        let header = match self.header {
            Some(header) => header,
            None if self.head.len() >= PREFIX_LEN => {
                Header::header_len(&self.head)?;
                return Err(Error::Truncated);
            }
            None => return Err(Error::Truncated),
        };
        check_header(&header, expected)?;
        let chunks = header.layout().check_blob_len(self.len)?;
        Ok(CheckedBlob {
            header,
            len: self.len,
            chunks,
            sha256,
        })
    }
}

/// [`BlobChecker`] for a blob that's in memory.
pub fn check_blob(blob: &[u8], expected: &Expected<'_>) -> Result<CheckedBlob> {
    let mut checker = BlobChecker::new();
    checker.update(blob)?;
    checker.finish(expected)
}

#[cfg(all(test, feature = "client"))]
mod tests {
    use super::*;
    use crate::format::tests::{data, file_meta, tree, ENTRY, VERSION};
    use crate::format::writer::{encrypt, FileParams};
    use crate::meta::{Metadata, RenditionMeta};

    fn digest(b: &[u8]) -> [u8; 32] {
        Sha256::digest(b).into()
    }

    #[test]
    fn valid_blobs_pass_in_any_pieces() {
        let t = tree();
        let meta = file_meta(70_000);
        let p = FileParams {
            entry_id: ENTRY,
            version_id: VERSION,
            chunk_shift: 16,
            chain: &t.chain,
            metadata: &meta,
        };
        let blob = encrypt(&t.vk, &p, &data(70_000)).unwrap();
        let header = Header::parse(&blob).unwrap();
        let expected = Expected {
            entry_id: ENTRY,
            version_id: VERSION,
            kind: BlobKind::Content,
            enc_meta: header.enc_meta(),
            declared_len: blob.len() as u64,
            content_digest: digest(&blob),
        };
        for piece in [1usize, 7, 113, 4096, blob.len()] {
            let mut c = BlobChecker::new();
            for part in blob.chunks(piece) {
                c.update(part).unwrap();
            }
            let checked = c.finish(&expected).unwrap();
            assert_eq!(checked.chunks, 2);
            assert_eq!(checked.len, blob.len() as u64);
            assert_eq!(checked.header, header);
        }
    }

    #[test]
    fn mismatches_are_reported() {
        let t = tree();
        let meta = file_meta(10);
        let p = FileParams {
            entry_id: ENTRY,
            version_id: VERSION,
            chunk_shift: 16,
            chain: &t.chain,
            metadata: &meta,
        };
        let blob = encrypt(&t.vk, &p, &data(10)).unwrap();
        let header = Header::parse(&blob).unwrap();
        let good = Expected {
            entry_id: ENTRY,
            version_id: VERSION,
            kind: BlobKind::Content,
            enc_meta: header.enc_meta(),
            declared_len: blob.len() as u64,
            content_digest: digest(&blob),
        };
        check_blob(&blob, &good).unwrap();
        let other = Id::from_bytes([0x99; 16]);
        let wrap = t.chain[0];
        let cases = [
            (
                Expected {
                    entry_id: other,
                    ..good
                },
                Field::EntryId,
            ),
            (
                Expected {
                    version_id: other,
                    ..good
                },
                Field::VersionId,
            ),
            (
                Expected {
                    kind: BlobKind::Rendition {
                        version_wrap: &wrap,
                        rendition_id: other,
                    },
                    ..good
                },
                Field::Rendition,
            ),
            (
                Expected {
                    enc_meta: &[0; 40],
                    ..good
                },
                Field::Metadata,
            ),
            (
                Expected {
                    content_digest: [0; 32],
                    ..good
                },
                Field::Digest,
            ),
            (
                Expected {
                    declared_len: blob.len() as u64 + 1,
                    ..good
                },
                Field::Length,
            ),
            (
                Expected {
                    declared_len: blob.len() as u64 - 1,
                    ..good
                },
                Field::Length,
            ),
        ];
        for (expected, field) in cases {
            assert_eq!(check_blob(&blob, &expected), Err(Error::Mismatch(field)));
        }
        // A blob cut inside its last chunk's tag.
        let short = &blob[..blob.len() - 1 - 10];
        let e = Expected {
            declared_len: short.len() as u64,
            content_digest: digest(short),
            ..good
        };
        assert_eq!(check_blob(short, &e), Err(Error::Mismatch(Field::Layout)));
        // Shorter than its header, or not IDE1 at all.
        let tiny = &blob[..50];
        let e = Expected {
            declared_len: tiny.len() as u64,
            content_digest: digest(tiny),
            ..good
        };
        assert_eq!(check_blob(tiny, &e), Err(Error::Truncated));
        let mut c = BlobChecker::new();
        assert_eq!(
            c.update(b"ID\x02\x00\x00\x00\x00\x00\x00\x00\x00\x00"),
            Err(Error::UnsupportedFormat)
        );
        // A limit cuts the stream off at the declared size.
        let mut c = BlobChecker::with_limit(blob.len() as u64);
        c.update(&blob).unwrap();
        assert_eq!(c.update(&[0]), Err(Error::Mismatch(Field::Length)));
        let mut c = BlobChecker::with_limit(blob.len() as u64 - 1);
        assert_eq!(c.update(&blob), Err(Error::Mismatch(Field::Length)));
    }

    #[test]
    fn renditions_must_carry_the_version_wrap() {
        let t = tree();
        let meta = Metadata::Rendition(RenditionMeta {
            height: 10,
            mime: "image/jpeg".into(),
            rendition: "thumb".into(),
            width: 10,
        });
        let p = FileParams {
            entry_id: ENTRY,
            version_id: VERSION,
            chunk_shift: 16,
            chain: &t.rendition_chain,
            metadata: &meta,
        };
        let blob = encrypt(&t.rendition_key, &p, &data(300)).unwrap();
        let header = Header::parse(&blob).unwrap();
        let version_wrap = t.chain[0];
        let rendition_id = *header.rendition_id().unwrap();
        let good = Expected {
            entry_id: ENTRY,
            version_id: VERSION,
            kind: BlobKind::Rendition {
                version_wrap: &version_wrap,
                rendition_id,
            },
            enc_meta: header.enc_meta(),
            declared_len: blob.len() as u64,
            content_digest: digest(&blob),
        };
        check_blob(&blob, &good).unwrap();
        let mut other = version_wrap;
        other.wrap[0] ^= 1;
        let bad = Expected {
            kind: BlobKind::Rendition {
                version_wrap: &other,
                rendition_id,
            },
            ..good
        };
        assert_eq!(
            check_blob(&blob, &bad),
            Err(Error::Mismatch(Field::KeyChain))
        );
        let another = Expected {
            kind: BlobKind::Rendition {
                version_wrap: &version_wrap,
                rendition_id: Id::from_bytes([0x31; 16]),
            },
            ..good
        };
        assert_eq!(
            check_blob(&blob, &another),
            Err(Error::Mismatch(Field::RenditionId))
        );
        let content = Expected {
            kind: BlobKind::Content,
            ..good
        };
        assert_eq!(
            check_blob(&blob, &content),
            Err(Error::Mismatch(Field::Rendition))
        );
    }
}
