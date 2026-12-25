//! Strict header parsing (§5.1, §5.4). Needs no keys.

use alloc::vec::Vec;

use sha2::{Digest, Sha256};

use crate::encode::Id;
use crate::format::chain::{parse_chain, ChainRecord, CHAIN_RECORD_LEN};
use crate::format::layout::{chunk_size, Layout};
use crate::format::{
    AEAD_AES_256_GCM, COMMITMENT_LEN, FLAG_RENDITION, FORMAT_VERSION, MAGIC, MAX_CHAIN_RECORDS,
    MAX_CHUNK_SHIFT, MAX_ENC_META_LEN, MAX_HEADER_LEN, MIN_CHUNK_SHIFT, MIN_ENC_META_LEN,
    MIN_HEADER_LEN, NONCE_SEED_LEN, PREFIX_LEN,
};
use crate::{Error, Result};

/// A parsed `IDE1` header. Its fields are only trustworthy after a client
/// checked the key commitment ([`crate::format::reader::open`]); the server
/// compares them with the request and the database instead.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Header {
    chunk_shift: u8,
    rendition: bool,
    entry_id: Id,
    version_id: Id,
    nonce_seed: [u8; NONCE_SEED_LEN],
    chain: Vec<ChainRecord>,
    meta_range: (usize, usize),
    bytes: Vec<u8>,
}

impl Header {
    /// Read `H` from the first 12 bytes, checking everything that comes
    /// before it. Readers that stream use this to know how much to fetch.
    pub fn header_len(prefix: &[u8]) -> Result<usize> {
        if prefix.len() < PREFIX_LEN {
            return Err(Error::Truncated);
        }
        if prefix[..4] != MAGIC
            || prefix[4] != FORMAT_VERSION
            || prefix[5] != AEAD_AES_256_GCM
            || !(MIN_CHUNK_SHIFT..=MAX_CHUNK_SHIFT).contains(&prefix[6])
            || prefix[7] & !FLAG_RENDITION != 0
        {
            return Err(Error::UnsupportedFormat);
        }
        let h = u32::from_be_bytes([prefix[8], prefix[9], prefix[10], prefix[11]]) as usize;
        if !(MIN_HEADER_LEN..=MAX_HEADER_LEN).contains(&h) {
            return Err(Error::Malformed);
        }
        Ok(h)
    }

    /// Parse the header at the start of `bytes`. Bytes after the header (the
    /// chunks) are ignored.
    pub fn parse(bytes: &[u8]) -> Result<Header> {
        let h = Self::header_len(bytes)?;
        if bytes.len() < h {
            return Err(Error::Truncated);
        }
        let header = &bytes[..h];
        let chunk_shift = header[6];
        let rendition = header[7] & FLAG_RENDITION != 0;
        let entry_id = Id::from_slice(&header[12..28])?;
        let version_id = Id::from_slice(&header[28..44])?;
        let mut nonce_seed = [0u8; NONCE_SEED_LEN];
        nonce_seed.copy_from_slice(&header[44..76]);
        let k = usize::from(u16::from_be_bytes([header[76], header[77]]));
        if k > MAX_CHAIN_RECORDS * CHAIN_RECORD_LEN || 78 + k + 4 > h - COMMITMENT_LEN {
            return Err(Error::Malformed);
        }
        let chain = parse_chain(&header[78..78 + k], rendition, &entry_id, &version_id)?;
        let at = 78 + k;
        let m = u32::from_be_bytes([header[at], header[at + 1], header[at + 2], header[at + 3]])
            as usize;
        if !(MIN_ENC_META_LEN..=MAX_ENC_META_LEN).contains(&m) || at + 4 + m + COMMITMENT_LEN != h {
            return Err(Error::Malformed);
        }
        Ok(Header {
            chunk_shift,
            rendition,
            entry_id,
            version_id,
            nonce_seed,
            chain,
            meta_range: (at + 4, at + 4 + m),
            bytes: header.to_vec(),
        })
    }

    /// The header length `H`.
    pub fn len(&self) -> usize {
        self.bytes.len()
    }

    /// Always false: a header is at least 114 bytes. (For clippy.)
    pub fn is_empty(&self) -> bool {
        false
    }

    /// The raw header bytes.
    pub fn as_bytes(&self) -> &[u8] {
        &self.bytes
    }

    /// The chunk shift `s`.
    pub fn chunk_shift(&self) -> u8 {
        self.chunk_shift
    }

    /// Plaintext bytes per chunk, `2^s`.
    pub fn chunk_size(&self) -> u64 {
        chunk_size(self.chunk_shift)
    }

    /// Whether this is a thumbnail or preview.
    pub fn is_rendition(&self) -> bool {
        self.rendition
    }

    /// The entry ID.
    pub fn entry_id(&self) -> &Id {
        &self.entry_id
    }

    /// The version ID. For a rendition, the version it belongs to.
    pub fn version_id(&self) -> &Id {
        &self.version_id
    }

    /// For a rendition, its ID (the child of the first chain record).
    pub fn rendition_id(&self) -> Option<&Id> {
        self.rendition.then(|| &self.chain[0].child_id)
    }

    /// The nonce seed.
    pub fn nonce_seed(&self) -> &[u8; NONCE_SEED_LEN] {
        &self.nonce_seed
    }

    /// The key chain.
    pub fn chain(&self) -> &[ChainRecord] {
        &self.chain
    }

    /// The encrypted metadata.
    pub fn enc_meta(&self) -> &[u8] {
        &self.bytes[self.meta_range.0..self.meta_range.1]
    }

    /// The bytes the key commitment covers, `header[0 .. H−32]`.
    pub fn committed(&self) -> &[u8] {
        &self.bytes[..self.len() - COMMITMENT_LEN]
    }

    /// The key commitment.
    pub fn commitment(&self) -> &[u8] {
        &self.bytes[self.len() - COMMITMENT_LEN..]
    }

    /// `SHA-256(header[0 .. H])`, the associated data of every chunk.
    pub fn hash(&self) -> [u8; 32] {
        Sha256::digest(&self.bytes).into()
    }

    /// The chunk layout for this header.
    pub fn layout(&self) -> Layout {
        Layout::new(self.len() as u64, self.chunk_shift)
    }
}

/// Write a header with an all-zero commitment, for the writer to fill in.
/// The caller checks the chain and the sizes first.
#[cfg(any(test, feature = "client"))]
pub(crate) fn encode_header(
    chunk_shift: u8,
    rendition: bool,
    entry_id: &Id,
    version_id: &Id,
    nonce_seed: &[u8; NONCE_SEED_LEN],
    chain: &[ChainRecord],
    enc_meta: &[u8],
) -> Result<Vec<u8>> {
    let k = chain.len() * CHAIN_RECORD_LEN;
    let h = MIN_HEADER_LEN + k + enc_meta.len();
    if chain.len() > MAX_CHAIN_RECORDS
        || !(MIN_ENC_META_LEN..=MAX_ENC_META_LEN).contains(&enc_meta.len())
        || h > MAX_HEADER_LEN
        || !(MIN_CHUNK_SHIFT..=MAX_CHUNK_SHIFT).contains(&chunk_shift)
    {
        return Err(Error::Malformed);
    }
    let mut out = Vec::with_capacity(h);
    out.extend_from_slice(&MAGIC);
    out.push(FORMAT_VERSION);
    out.push(AEAD_AES_256_GCM);
    out.push(chunk_shift);
    out.push(if rendition { FLAG_RENDITION } else { 0 });
    out.extend_from_slice(&(h as u32).to_be_bytes());
    out.extend_from_slice(entry_id.as_bytes());
    out.extend_from_slice(version_id.as_bytes());
    out.extend_from_slice(nonce_seed);
    out.extend_from_slice(&(k as u16).to_be_bytes());
    for record in chain {
        out.extend_from_slice(&record.to_bytes());
    }
    out.extend_from_slice(&(enc_meta.len() as u32).to_be_bytes());
    out.extend_from_slice(enc_meta);
    out.extend_from_slice(&[0u8; COMMITMENT_LEN]);
    debug_assert_eq!(out.len(), h);
    Ok(out)
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;
    use crate::format::chain::tests::{content_chain, rendition_chain, ENTRY, VERSION};

    pub(crate) fn sample(rendition: bool) -> Vec<u8> {
        let chain = if rendition {
            rendition_chain()
        } else {
            content_chain()
        };
        encode_header(20, rendition, &ENTRY, &VERSION, &[9; 32], &chain, &[7; 40]).unwrap()
    }

    #[test]
    fn headers_round_trip() {
        let bytes = sample(false);
        assert_eq!(bytes.len(), MIN_HEADER_LEN + 3 * CHAIN_RECORD_LEN + 40);
        let mut blob = bytes.clone();
        blob.extend_from_slice(&[1, 2, 3]);
        let h = Header::parse(&blob).unwrap();
        assert_eq!(h.len(), bytes.len());
        assert_eq!(h.as_bytes(), &bytes[..]);
        assert_eq!(h.chunk_size(), 1 << 20);
        assert!(!h.is_rendition());
        assert_eq!(h.entry_id(), &ENTRY);
        assert_eq!(h.version_id(), &VERSION);
        assert_eq!(h.nonce_seed(), &[9; 32]);
        assert_eq!(h.chain(), &content_chain()[..]);
        assert_eq!(h.enc_meta(), &[7; 40]);
        assert_eq!(h.commitment(), &[0; 32]);
        assert_eq!(h.committed().len(), bytes.len() - 32);
        assert_eq!(h.rendition_id(), None);
        assert_eq!(Header::header_len(&bytes).unwrap(), bytes.len());
        let r = Header::parse(&sample(true)).unwrap();
        assert!(r.is_rendition());
        assert_eq!(r.rendition_id(), Some(&rendition_chain()[0].child_id));
    }

    #[test]
    fn unknown_values_are_unsupported() {
        let bytes = sample(false);
        let cases: [(usize, u8); 9] = [
            (0, b'X'),
            (3, b'2'),
            (4, 2),
            (4, 0),
            (5, 2),
            (6, 15),
            (6, 25),
            (7, 2),
            (7, 0x80),
        ];
        for (at, value) in cases {
            let mut b = bytes.clone();
            b[at] = value;
            assert_eq!(
                Header::parse(&b),
                Err(Error::UnsupportedFormat),
                "byte {at} = {value}"
            );
        }
    }

    #[test]
    fn lengths_are_checked() {
        let bytes = sample(false);
        assert_eq!(Header::parse(&bytes[..11]), Err(Error::Truncated));
        assert_eq!(
            Header::parse(&bytes[..bytes.len() - 1]),
            Err(Error::Truncated)
        );
        let set_u32 =
            |b: &mut Vec<u8>, at: usize, v: u32| b[at..at + 4].copy_from_slice(&v.to_be_bytes());
        // H too small, too large, or not 114 + K + M.
        for h in [113u32, 65_537, bytes.len() as u32 - 1] {
            let mut b = bytes.clone();
            set_u32(&mut b, 8, h);
            assert!(Header::parse(&b).is_err(), "H = {h}");
        }
        let mut b = bytes.clone();
        b.push(0);
        set_u32(&mut b, 8, bytes.len() as u32 + 1);
        assert_eq!(Header::parse(&b), Err(Error::Malformed));
        // K not a multiple of 117.
        let mut b = bytes.clone();
        b[77] = b[77].wrapping_add(1);
        assert_eq!(Header::parse(&b), Err(Error::Malformed));
        // M too short to hold the metadata salt and a tag, or bigger than the
        // header.
        let at = 78 + 3 * CHAIN_RECORD_LEN;
        for m in [0u32, 15, 31, 41, 16 * 1024 + 1] {
            let mut b = bytes.clone();
            set_u32(&mut b, at, m);
            assert_eq!(Header::parse(&b), Err(Error::Malformed), "M = {m}");
        }
        // A rendition flag on a content chain.
        let mut b = bytes.clone();
        b[7] = FLAG_RENDITION;
        assert_eq!(Header::parse(&b), Err(Error::Malformed));
    }

    #[test]
    fn encoder_refuses_bad_sizes() {
        let chain = content_chain();
        assert!(encode_header(15, false, &ENTRY, &VERSION, &[0; 32], &chain, &[0; 16]).is_err());
        assert!(encode_header(20, false, &ENTRY, &VERSION, &[0; 32], &chain, &[0; 31]).is_err());
        assert!(encode_header(20, false, &ENTRY, &VERSION, &[0; 32], &chain, &[0; 32]).is_ok());
        assert!(encode_header(
            20,
            false,
            &ENTRY,
            &VERSION,
            &[0; 32],
            &chain,
            &[0; 16 * 1024 + 1]
        )
        .is_err());
    }
}
