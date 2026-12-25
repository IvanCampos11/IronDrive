//! Writing `IDE1` blobs (§5).
//!
//! [`start`] builds the header and returns an [`Encryptor`] for the chunks.
//! It draws a fresh nonce seed and metadata salt every time, so the content
//! and metadata keys are new for every blob even if a version key were
//! reused. Still, a version key encrypts exactly one plaintext (§5.3).
//! Resuming an upload re-encrypts with the same key, seed and salt only after
//! checking the plaintext is unchanged (§7.1).

use alloc::vec::Vec;

use aes_gcm::aead::consts::U12;
use aes_gcm::aead::AeadInOut;
use aes_gcm::{Aes256Gcm, KeyInit, Nonce};
use hmac::{Hmac, Mac};
use sha2::{Digest, Sha256};

use crate::encode::Id;
use crate::format::chain::{check_chain, ChainRecord};
use crate::format::header::{encode_header, Header};
use crate::format::layout::chunk_size;
use crate::format::{COMMITMENT_LEN, MAX_CHUNK_SHIFT, MIN_CHUNK_SHIFT, NONCE_SEED_LEN, TAG_LEN};
use crate::kdf::{commitment_key, content_key};
use crate::keys::Key;
use crate::meta::{encrypt_metadata_with, Metadata, META_SALT_LEN};
use crate::{rng, Error, Result};

/// What goes into a header.
#[derive(Clone, Copy, Debug)]
pub struct FileParams<'a> {
    /// The entry.
    pub entry_id: Id,
    /// The version (for a rendition: the version it belongs to).
    pub version_id: Id,
    /// `s`, usually [`crate::format::DEFAULT_CHUNK_SHIFT`].
    pub chunk_shift: u8,
    /// The key chain, starting with this version's record (or the rendition's).
    pub chain: &'a [ChainRecord],
    /// The metadata. Its kind decides the rendition flag.
    pub metadata: &'a Metadata,
}

/// Encrypts the chunks of one blob, in order.
pub struct Encryptor {
    cipher: Aes256Gcm,
    header_hash: [u8; 32],
    chunk_size: usize,
    next_index: u64,
    finished: bool,
    size: Option<u64>,
    written: u64,
}

/// The chunk nonce: `u64(index) ‖ 00 00 00 ‖ last`.
pub fn chunk_nonce(index: u64, last: bool) -> [u8; 12] {
    let mut nonce = [0u8; 12];
    nonce[..8].copy_from_slice(&index.to_be_bytes());
    nonce[11] = u8::from(last);
    nonce
}

/// Build the header for `key` (the version key, or the rendition key) with a
/// random nonce seed and metadata salt.
pub fn start(key: &Key, params: &FileParams<'_>) -> Result<(Vec<u8>, Encryptor)> {
    let nonce_seed = rng::array::<NONCE_SEED_LEN>()?;
    let meta_salt = rng::array::<META_SALT_LEN>()?;
    start_with(key, params, &nonce_seed, &meta_salt)
}

/// [`start`] with a fixed nonce seed and metadata salt, for test vectors.
#[cfg(any(test, feature = "hazmat"))]
pub fn start_derand(
    key: &Key,
    params: &FileParams<'_>,
    nonce_seed: &[u8; NONCE_SEED_LEN],
    meta_salt: &[u8; META_SALT_LEN],
) -> Result<(Vec<u8>, Encryptor)> {
    start_with(key, params, nonce_seed, meta_salt)
}

fn start_with(
    key: &Key,
    params: &FileParams<'_>,
    nonce_seed: &[u8; NONCE_SEED_LEN],
    meta_salt: &[u8; META_SALT_LEN],
) -> Result<(Vec<u8>, Encryptor)> {
    if !(MIN_CHUNK_SHIFT..=MAX_CHUNK_SHIFT).contains(&params.chunk_shift) {
        return Err(Error::UnsupportedFormat);
    }
    let rendition = params.metadata.is_rendition();
    check_chain(
        params.chain,
        rendition,
        &params.entry_id,
        &params.version_id,
    )?;
    let enc_meta = encrypt_metadata_with(
        key,
        &params.entry_id,
        &params.version_id,
        params.metadata,
        meta_salt,
    )?;
    let mut header = encode_header(
        params.chunk_shift,
        rendition,
        &params.entry_id,
        &params.version_id,
        nonce_seed,
        params.chain,
        &enc_meta,
    )?;
    let h = header.len();
    let mut mac = <Hmac<Sha256> as KeyInit>::new_from_slice(commitment_key(key).as_bytes())
        .map_err(|_| Error::Malformed)?;
    mac.update(&header[..h - COMMITMENT_LEN]);
    let tag: [u8; 32] = mac.finalize().into_bytes().into();
    header[h - COMMITMENT_LEN..].copy_from_slice(&tag);
    // Never hand out a header that readers would refuse.
    Header::parse(&header)?;
    let cipher = Aes256Gcm::new_from_slice(content_key(key, nonce_seed).as_bytes())
        .map_err(|_| Error::Malformed)?;
    let encryptor = Encryptor {
        cipher,
        header_hash: Sha256::digest(&header).into(),
        chunk_size: chunk_size(params.chunk_shift) as usize,
        next_index: 0,
        finished: false,
        size: params.metadata.size(),
        written: 0,
    };
    Ok((header, encryptor))
}

impl Encryptor {
    /// Plaintext bytes per chunk.
    pub fn chunk_size(&self) -> usize {
        self.chunk_size
    }

    /// Whether the last chunk was written.
    pub fn is_finished(&self) -> bool {
        self.finished
    }

    /// Stop checking the padding and `size` rules, so tests and negative
    /// vectors can make blobs that readers must refuse.
    #[cfg(any(test, feature = "hazmat"))]
    pub fn skip_size_checks(&mut self) {
        self.size = None;
    }

    /// Encrypt the next chunk. Every chunk but the last must be exactly
    /// [`Encryptor::chunk_size`] bytes; the last can be 0 to that many. For
    /// a file, the bytes after the metadata `size` must be zero (padding,
    /// §5.6), and the plaintext can't be shorter than `size`.
    pub fn encrypt_chunk(&mut self, plaintext: &[u8], last: bool) -> Result<Vec<u8>> {
        let mut buf = Vec::with_capacity(plaintext.len() + TAG_LEN);
        buf.extend_from_slice(plaintext);
        self.encrypt_chunk_in_place(&mut buf, last)?;
        Ok(buf)
    }

    /// [`Encryptor::encrypt_chunk`] in place: `buf` holds the plaintext and
    /// gets the ciphertext and tag.
    pub fn encrypt_chunk_in_place(&mut self, buf: &mut Vec<u8>, last: bool) -> Result<()> {
        if self.finished {
            return Err(Error::TrailingData);
        }
        let len = buf.len();
        if (!last && len != self.chunk_size) || len > self.chunk_size {
            return Err(Error::Malformed);
        }
        if let Some(size) = self.size {
            let start = self.written;
            let end = start + len as u64;
            if end > size {
                let from = size.saturating_sub(start) as usize;
                if buf[from..].iter().any(|&b| b != 0) {
                    return Err(Error::TrailingData);
                }
            }
            if last && end < size {
                return Err(Error::Truncated);
            }
        }
        let nonce = Nonce::<U12>::from(chunk_nonce(self.next_index, last));
        self.cipher
            .encrypt_in_place(&nonce, &self.header_hash, buf)
            .map_err(|_| Error::Malformed)?;
        self.written += len as u64;
        self.next_index = self.next_index.checked_add(1).ok_or(Error::Malformed)?;
        self.finished = last;
        Ok(())
    }
}

/// Encrypt a whole plaintext into one blob, with the shortest layout. For
/// small files, tests and vectors; large files go through [`Encryptor`].
pub fn encrypt(key: &Key, params: &FileParams<'_>, plaintext: &[u8]) -> Result<Vec<u8>> {
    let (header, enc) = start(key, params)?;
    encrypt_all(header, enc, plaintext)
}

/// [`encrypt`] with a fixed nonce seed and metadata salt, for test vectors.
#[cfg(any(test, feature = "hazmat"))]
pub fn encrypt_derand(
    key: &Key,
    params: &FileParams<'_>,
    plaintext: &[u8],
    nonce_seed: &[u8; NONCE_SEED_LEN],
    meta_salt: &[u8; META_SALT_LEN],
) -> Result<Vec<u8>> {
    let (header, enc) = start_derand(key, params, nonce_seed, meta_salt)?;
    encrypt_all(header, enc, plaintext)
}

fn encrypt_all(mut out: Vec<u8>, mut enc: Encryptor, plaintext: &[u8]) -> Result<Vec<u8>> {
    let cs = enc.chunk_size();
    let n = plaintext.len().div_ceil(cs).max(1);
    out.reserve(plaintext.len() + n * TAG_LEN);
    for i in 0..n {
        let chunk = &plaintext[i * cs..plaintext.len().min((i + 1) * cs)];
        out.extend_from_slice(&enc.encrypt_chunk(chunk, i + 1 == n)?);
    }
    Ok(out)
}
