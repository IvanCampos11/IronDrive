//! Reading `IDE1` blobs (§5.4).
//!
//! Order: parse the header strictly ([`Header::parse`]), get the key (from
//! the database wraps, or [`unwrap_chain`] from an ancestor key), [`open`]
//! (checks the key commitment in constant time and decrypts the metadata),
//! then decrypt chunks. [`StreamDecryptor`] enforces chunk order, the last
//! chunk, and the `size` rules: output is exactly `size` bytes, anything
//! after it must be zero, and fewer bytes is an error.
//!
//! Clients write downloads to a temporary file and keep it only after
//! [`StreamDecryptor::finish`] succeeds.

use alloc::vec::Vec;

use aes_gcm::aead::consts::U12;
use aes_gcm::aead::AeadInOut;
use aes_gcm::{Aes256Gcm, KeyInit, Nonce};
use hmac::{Hmac, Mac};
use sha2::Sha256;
use zeroize::Zeroizing;

use crate::format::chain::ChainRecord;
use crate::format::header::Header;
use crate::format::layout::Layout;
use crate::format::writer::chunk_nonce;
use crate::format::TAG_LEN;
use crate::kdf::{commitment_key, content_key};
use crate::keys::Key;
use crate::meta::{decrypt_metadata, Metadata};
use crate::wrap::unwrap;
use crate::{Error, Result};

/// Decrypts the chunks of one blob after its header was opened.
pub struct Decryptor {
    cipher: Aes256Gcm,
    content_key: Key,
    header_hash: [u8; 32],
    layout: Layout,
    metadata: Metadata,
}

/// Unwrap a key chain from the top: `top` is the key that wraps the last
/// record (the space root at that record's epoch). Returns the key the first
/// record wraps: the version key, or the rendition key. Pass a prefix of the
/// chain to start lower down, with the key of that prefix's last parent.
pub fn unwrap_chain(chain: &[ChainRecord], top: &Key) -> Result<Key> {
    let mut key = top.clone();
    for record in chain.iter().rev() {
        key = unwrap(&key, &record.wrap, &record.context())?;
    }
    Ok(key)
}

/// Check the key commitment and decrypt the metadata. `key` is the version
/// key, or the rendition key for a rendition. A key that doesn't match the
/// commitment is [`Error::Commitment`].
pub fn open(header: &Header, key: &Key) -> Result<Decryptor> {
    let mut mac = <Hmac<Sha256> as KeyInit>::new_from_slice(commitment_key(key).as_bytes())
        .map_err(|_| Error::Malformed)?;
    mac.update(header.committed());
    mac.verify_slice(header.commitment())
        .map_err(|_| Error::Commitment)?;
    let metadata = decrypt_metadata(
        key,
        header.entry_id(),
        header.version_id(),
        header.enc_meta(),
        header.is_rendition(),
    )?;
    let content_key = content_key(key, header.nonce_seed());
    let cipher = Aes256Gcm::new_from_slice(content_key.as_bytes()).map_err(|_| Error::Malformed)?;
    Ok(Decryptor {
        cipher,
        content_key,
        header_hash: header.hash(),
        layout: header.layout(),
        metadata,
    })
}

impl Decryptor {
    /// The decrypted metadata.
    pub fn metadata(&self) -> &Metadata {
        &self.metadata
    }

    /// The layout, for seeking and range requests.
    pub fn layout(&self) -> Layout {
        self.layout
    }

    /// The content key, for clients that decrypt chunks with WebCrypto
    /// (§12.2.2). It opens this one version's chunks and nothing else.
    pub fn content_key(&self) -> &Key {
        &self.content_key
    }

    /// The associated data of every chunk, `SHA-256(header)`.
    pub fn header_hash(&self) -> &[u8; 32] {
        &self.header_hash
    }

    /// Decrypt chunk `index` on its own (random access). The caller says
    /// whether it's the last chunk (from the blob length, see
    /// [`Layout::stored_chunk_len`]); a wrong answer fails authentication.
    pub fn decrypt_chunk(
        &self,
        index: u64,
        stored: &[u8],
        last: bool,
    ) -> Result<Zeroizing<Vec<u8>>> {
        let full = self.layout.chunk_shift;
        let full = (1usize << full) + TAG_LEN;
        let len_ok = if last {
            (TAG_LEN..=full).contains(&stored.len())
        } else {
            stored.len() == full
        };
        if !len_ok {
            return Err(Error::Malformed);
        }
        let mut buf = Zeroizing::new(Vec::with_capacity(stored.len()));
        buf.extend_from_slice(stored);
        let nonce = Nonce::<U12>::from(chunk_nonce(index, last));
        self.cipher
            .decrypt_in_place(&nonce, &self.header_hash, &mut *buf)
            .map_err(|_| Error::Decrypt)?;
        Ok(buf)
    }
}

/// Decrypts chunks in order and applies the `size` rules.
pub struct StreamDecryptor {
    decryptor: Decryptor,
    next: u64,
    written: u64,
    done: bool,
}

impl StreamDecryptor {
    /// Start at chunk 0.
    pub fn new(decryptor: Decryptor) -> Self {
        StreamDecryptor {
            decryptor,
            next: 0,
            written: 0,
            done: false,
        }
    }

    /// The decrypted metadata.
    pub fn metadata(&self) -> &Metadata {
        self.decryptor.metadata()
    }

    /// Decrypt the next stored chunk and return the plaintext to output:
    /// cut at `size` for a file, with the rest checked to be zero. A chunk
    /// after the last one is [`Error::TrailingData`].
    pub fn push(&mut self, stored: &[u8], last: bool) -> Result<Zeroizing<Vec<u8>>> {
        if self.done {
            return Err(Error::TrailingData);
        }
        let mut plain = self.decryptor.decrypt_chunk(self.next, stored, last)?;
        self.next += 1;
        self.done = last;
        if let Some(size) = self.decryptor.metadata.size() {
            let keep = size.saturating_sub(self.written).min(plain.len() as u64) as usize;
            if plain[keep..].iter().any(|&b| b != 0) {
                return Err(Error::TrailingData);
            }
            plain.truncate(keep);
        }
        self.written += plain.len() as u64;
        Ok(plain)
    }

    /// Whether the last chunk was seen.
    pub fn is_done(&self) -> bool {
        self.done
    }

    /// Succeeds only if the last chunk was seen and, for a file, exactly
    /// `size` bytes came out.
    pub fn finish(self) -> Result<()> {
        if !self.done {
            return Err(Error::Truncated);
        }
        match self.decryptor.metadata.size() {
            Some(size) if self.written != size => Err(Error::Truncated),
            _ => Ok(()),
        }
    }
}

/// Decrypt a whole blob. For small files, tests and vectors; large files go
/// through [`StreamDecryptor`].
pub fn decrypt(blob: &[u8], key: &Key) -> Result<(Metadata, Zeroizing<Vec<u8>>)> {
    let header = Header::parse(blob)?;
    let layout = header.layout();
    let n = layout.check_blob_len(blob.len() as u64)?;
    let mut stream = StreamDecryptor::new(open(&header, key)?);
    let mut out = Zeroizing::new(Vec::with_capacity(blob.len()));
    for i in 0..n {
        let (len, last) = layout.stored_chunk_len(blob.len() as u64, i)?;
        let start = layout.chunk_offset(i).ok_or(Error::Malformed)? as usize;
        let chunk = &blob[start..start + len as usize];
        out.extend_from_slice(&stream.push(chunk, last)?);
    }
    let metadata = stream.metadata().clone();
    stream.finish()?;
    Ok((metadata, out))
}
