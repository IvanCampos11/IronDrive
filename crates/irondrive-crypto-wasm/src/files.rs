//! `IDE1` files (§5).

use irondrive_crypto::format::chain::{ChainRecord, CHAIN_RECORD_LEN};
use irondrive_crypto::format::header::Header;
use irondrive_crypto::format::reader::{self, BlobRef, Decryptor};
use irondrive_crypto::format::writer::{self, chunk_nonce, Encryptor, FileParams};
use irondrive_crypto::meta::Metadata;
use wasm_bindgen::prelude::*;

use crate::text::metadata_from_json;
use crate::{id, js, key};

/// Encrypts one file version, chunk by chunk.
#[wasm_bindgen]
pub struct FileEncryptor {
    inner: Encryptor,
    header: Vec<u8>,
}

#[wasm_bindgen]
impl FileEncryptor {
    /// Start a blob. `key` is the version key (or rendition key), `chain` the
    /// key chain records (117 bytes each), `metadata` the metadata as JSON
    /// (any field order; it's written canonically).
    #[wasm_bindgen(constructor)]
    pub fn new(
        key_bytes: &[u8],
        entry_id: &str,
        version_id: &str,
        chunk_shift: u8,
        chain: &[u8],
        metadata: &str,
        rendition: bool,
    ) -> Result<FileEncryptor, JsError> {
        let records = chain
            .chunks(CHAIN_RECORD_LEN)
            .map(ChainRecord::parse)
            .collect::<Result<Vec<_>, _>>()
            .map_err(js)?;
        let meta: Metadata = metadata_from_json(metadata, rendition)?;
        let params = FileParams {
            entry_id: id(entry_id)?,
            version_id: id(version_id)?,
            chunk_shift,
            chain: &records,
            metadata: &meta,
        };
        let (header, inner) = writer::start(&key(key_bytes)?, &params).map_err(js)?;
        Ok(FileEncryptor { inner, header })
    }

    /// The header, which goes first in the blob.
    pub fn header(&self) -> Vec<u8> {
        self.header.clone()
    }

    /// Plaintext bytes per chunk.
    #[wasm_bindgen(js_name = chunkSize)]
    pub fn chunk_size(&self) -> u32 {
        self.inner.chunk_size() as u32
    }

    /// Encrypt the next chunk (full size unless it's the last).
    #[wasm_bindgen(js_name = encryptChunk)]
    pub fn encrypt_chunk(&mut self, plaintext: &[u8], last: bool) -> Result<Vec<u8>, JsError> {
        self.inner.encrypt_chunk(plaintext, last).map_err(js)
    }
}

/// The blob the caller asked for: the header must name exactly these IDs
/// (§5.4). `rendition_id` is set for a thumbnail or preview.
fn blob_ref(
    entry_id: &str,
    version_id: &str,
    rendition_id: Option<String>,
) -> Result<BlobRef, JsError> {
    let (entry, version) = (id(entry_id)?, id(version_id)?);
    Ok(match rendition_id {
        Some(r) => BlobRef::rendition(entry, version, id(&r)?),
        None => BlobRef::content(entry, version),
    })
}

/// Decrypts one blob after checking its header and key commitment.
#[wasm_bindgen]
pub struct FileDecryptor {
    inner: Decryptor,
    header_len: u32,
}

#[wasm_bindgen]
impl FileDecryptor {
    /// Parse the header, check that it names the blob that was asked for
    /// (`entry_id`, `version_id`, and `rendition_id` for a thumbnail or
    /// preview; the source's IDs for a copy), check the key commitment and
    /// decrypt the metadata. Another blob throws `entry_id_mismatch`,
    /// `version_id_mismatch`, `rendition_mismatch` or `rendition_id_mismatch`.
    #[wasm_bindgen(constructor)]
    pub fn new(
        header: &[u8],
        key_bytes: &[u8],
        entry_id: &str,
        version_id: &str,
        rendition_id: Option<String>,
    ) -> Result<FileDecryptor, JsError> {
        let parsed = Header::parse(header).map_err(js)?;
        let want = blob_ref(entry_id, version_id, rendition_id)?;
        let inner = reader::open(&parsed, &key(key_bytes)?, &want).map_err(js)?;
        Ok(FileDecryptor {
            inner,
            header_len: parsed.len() as u32,
        })
    }

    /// The metadata as canonical JSON.
    pub fn metadata(&self) -> Result<String, JsError> {
        let json = self.inner.metadata().to_json().map_err(js)?;
        String::from_utf8(json).map_err(|_| JsError::new("invalid_metadata"))
    }

    /// The content key, for decrypting chunks with WebCrypto AES-GCM. It opens
    /// this one version and nothing else.
    #[wasm_bindgen(js_name = contentKey)]
    pub fn content_key(&self) -> Vec<u8> {
        self.inner.content_key().as_bytes().to_vec()
    }

    /// The associated data of every chunk, `SHA-256(header)`.
    #[wasm_bindgen(js_name = headerHash)]
    pub fn header_hash(&self) -> Vec<u8> {
        self.inner.header_hash().to_vec()
    }

    /// `H`, where chunk 0 starts.
    #[wasm_bindgen(js_name = headerLength)]
    pub fn header_length(&self) -> u32 {
        self.header_len
    }

    /// Plaintext bytes per chunk.
    #[wasm_bindgen(js_name = chunkSize)]
    pub fn chunk_size(&self) -> u32 {
        1u32 << self.inner.layout().chunk_shift
    }

    /// Decrypt chunk `index`; `last` says whether it's the last one.
    #[wasm_bindgen(js_name = decryptChunk)]
    pub fn decrypt_chunk(&self, index: u32, stored: &[u8], last: bool) -> Result<Vec<u8>, JsError> {
        Ok(self
            .inner
            .decrypt_chunk(u64::from(index), stored, last)
            .map_err(js)?
            .to_vec())
    }
}

/// The 12-byte nonce of a chunk, for WebCrypto.
#[wasm_bindgen(js_name = chunkNonce)]
pub fn nonce(index: u32, last: bool) -> Vec<u8> {
    chunk_nonce(u64::from(index), last).to_vec()
}

/// Decrypt a whole blob that should be the one named by the IDs (see
/// [`FileDecryptor::new`]); returns exactly `size` bytes.
#[wasm_bindgen(js_name = decryptFile)]
pub fn decrypt_file(
    blob: &[u8],
    key_bytes: &[u8],
    entry_id: &str,
    version_id: &str,
    rendition_id: Option<String>,
) -> Result<Vec<u8>, JsError> {
    let want = blob_ref(entry_id, version_id, rendition_id)?;
    Ok(reader::decrypt(blob, &key(key_bytes)?, &want)
        .map_err(js)?
        .1
        .to_vec())
}

/// Open a blob's key chain from the key that wraps its top record.
#[wasm_bindgen(js_name = unwrapChain)]
pub fn unwrap_chain(header: &[u8], top_key: &[u8]) -> Result<Vec<u8>, JsError> {
    let parsed = Header::parse(header).map_err(js)?;
    Ok(reader::unwrap_chain(parsed.chain(), &key(top_key)?)
        .map_err(js)?
        .as_bytes()
        .to_vec())
}

/// `H` from the first 12 bytes of a blob, so a reader knows how much to fetch.
#[wasm_bindgen(js_name = headerLength)]
pub fn header_length(prefix: &[u8]) -> Result<u32, JsError> {
    Ok(Header::header_len(prefix).map_err(js)? as u32)
}

/// A running SHA-256, for the ciphertext an upload sends (`Content-Digest`)
/// and the plaintext it reads (the metadata's `sha256`).
#[wasm_bindgen]
pub struct Sha256Hasher(sha2::Sha256);

#[wasm_bindgen]
impl Sha256Hasher {
    #[wasm_bindgen(constructor)]
    pub fn new() -> Sha256Hasher {
        use sha2::Digest;
        Sha256Hasher(sha2::Sha256::new())
    }

    pub fn update(&mut self, data: &[u8]) {
        use sha2::Digest;
        self.0.update(data);
    }

    /// The digest so far; the hasher keeps going.
    pub fn digest(&self) -> Vec<u8> {
        use sha2::Digest;
        self.0.clone().finalize().to_vec()
    }
}

impl Default for Sha256Hasher {
    fn default() -> Self {
        Self::new()
    }
}
