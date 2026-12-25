//! Version metadata (§6.3).
//!
//! Canonical JSON: an object with exactly the fields below in alphabetical
//! order, no whitespace, strings escaped as `serde_json` writes them (only
//! `"`, `\` and control characters), integers without sign or exponent
//! tricks. Readers parse strictly and then require that writing the result
//! again gives the same bytes, so there is one encoding per value. Duplicate
//! and unknown keys are refused.
//!
//! - File: `{"mime","mtime","name","path","sha256","size"}`. `mtime` is Unix
//!   milliseconds (may be negative), `path` the ancestor names at write time,
//!   `sha256` the plaintext hash in lowercase hex, `size` the true plaintext
//!   size (padding comes after it, §5.6).
//! - Rendition: `{"height","mime","rendition","width"}`. Renditions have no
//!   `size`: their plaintext is all of their chunks.
//!
//! `enc_meta = salt (16) ‖ AES-256-GCM(metadata key, 00…01, json, ad)`. The
//! metadata key is `HKDF(VK, salt, "irondrive/v1/meta")` with a fresh random
//! salt (§4.5), so each key encrypts once even if a version key were ever
//! reused, and the fixed nonce is safe. Associated data:
//! `"irondrive/v1/meta" ‖ entry_id ‖ version_id`.

use alloc::string::String;
use alloc::vec::Vec;

use serde::{Deserialize, Serialize};

use crate::encode::{labels, Encoder, Id};
use crate::kdf::metadata_key;
use crate::keys::Key;
use crate::names::check_name;
use crate::wrap::{aes_gcm_decrypt, aes_gcm_encrypt, NONCE_LEN, TAG_LEN};
use crate::{rng, Error, Result};

/// Length of the salt at the start of `enc_meta`.
pub const META_SALT_LEN: usize = 16;
/// Shortest encrypted metadata: the salt and the tag.
pub const MIN_ENC_META_LEN: usize = crate::format::MIN_ENC_META_LEN;
/// Longest encrypted metadata (`M` in the header, §5.1).
pub const MAX_ENC_META_LEN: usize = crate::format::MAX_ENC_META_LEN;
/// Longest metadata JSON.
pub const MAX_META_JSON_LEN: usize = MAX_ENC_META_LEN - MIN_ENC_META_LEN;

const _: () = assert!(MIN_ENC_META_LEN == META_SALT_LEN + TAG_LEN);
/// Most ancestor names in `path`.
pub const MAX_PATH_DEPTH: usize = 64;
/// The metadata nonce. Every salt gives a new key, used exactly once.
pub const META_NONCE: [u8; NONCE_LEN] = [0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1];

/// Metadata of a file version.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct FileMeta {
    /// MIME type, printable ASCII.
    pub mime: String,
    /// Modification time set by the client, Unix milliseconds.
    pub mtime: i64,
    /// File name.
    pub name: String,
    /// Ancestor names at write time, from the top.
    pub path: Vec<String>,
    /// SHA-256 of the plaintext (the first `size` bytes).
    #[serde(with = "hex32")]
    pub sha256: [u8; 32],
    /// Plaintext size in bytes.
    pub size: u64,
}

/// Metadata of a thumbnail or preview (§16.1).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RenditionMeta {
    /// Height in pixels.
    pub height: u32,
    /// MIME type, printable ASCII.
    pub mime: String,
    /// `thumb`, `preview`, `pages`, `poster`, …: lowercase ASCII, digits and
    /// `-`, at most 32 bytes.
    pub rendition: String,
    /// Width in pixels.
    pub width: u32,
}

/// Metadata of a blob.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Metadata {
    /// A file version.
    File(FileMeta),
    /// A rendition.
    Rendition(RenditionMeta),
}

impl Metadata {
    /// Whether this is rendition metadata.
    pub fn is_rendition(&self) -> bool {
        matches!(self, Metadata::Rendition(_))
    }

    /// The true plaintext size, for a file.
    pub fn size(&self) -> Option<u64> {
        match self {
            Metadata::File(f) => Some(f.size),
            Metadata::Rendition(_) => None,
        }
    }

    /// Check the fields.
    pub fn check(&self) -> Result<()> {
        let ok = match self {
            Metadata::File(f) => {
                check_name(&f.name).is_ok()
                    && f.path.len() <= MAX_PATH_DEPTH
                    && f.path.iter().all(|n| check_name(n).is_ok())
                    && mime_ok(&f.mime)
            }
            Metadata::Rendition(r) => {
                mime_ok(&r.mime)
                    && !r.rendition.is_empty()
                    && r.rendition.len() <= 32
                    && r.rendition
                        .bytes()
                        .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
                    && r.width > 0
                    && r.height > 0
            }
        };
        if ok {
            Ok(())
        } else {
            Err(Error::InvalidMetadata)
        }
    }

    /// The canonical JSON.
    pub fn to_json(&self) -> Result<Vec<u8>> {
        self.check()?;
        let json = match self {
            Metadata::File(f) => serde_json::to_vec(f),
            Metadata::Rendition(r) => serde_json::to_vec(r),
        }
        .map_err(|_| Error::InvalidMetadata)?;
        if json.len() > MAX_META_JSON_LEN {
            return Err(Error::InvalidMetadata);
        }
        Ok(json)
    }

    /// Parse canonical JSON strictly. `rendition` says which kind to expect
    /// (the header's rendition flag).
    pub fn from_json(json: &[u8], rendition: bool) -> Result<Self> {
        if json.len() > MAX_META_JSON_LEN {
            return Err(Error::InvalidMetadata);
        }
        let meta = if rendition {
            serde_json::from_slice(json).map(Metadata::Rendition)
        } else {
            serde_json::from_slice(json).map(Metadata::File)
        }
        .map_err(|_| Error::InvalidMetadata)?;
        if meta.to_json()? != json {
            return Err(Error::InvalidMetadata);
        }
        Ok(meta)
    }
}

fn mime_ok(mime: &str) -> bool {
    !mime.is_empty() && mime.len() <= 255 && mime.bytes().all(|b| (0x20..0x7f).contains(&b))
}

/// `"irondrive/v1/meta" ‖ entry_id ‖ version_id`.
pub fn meta_associated_data(entry_id: &Id, version_id: &Id) -> Vec<u8> {
    Encoder::new(labels::META)
        .id(entry_id)
        .id(version_id)
        .finish()
}

/// Encrypt metadata under `vk` (the version key, or the rendition key for a
/// rendition) with a fresh random salt.
pub fn encrypt_metadata(
    vk: &Key,
    entry_id: &Id,
    version_id: &Id,
    meta: &Metadata,
) -> Result<Vec<u8>> {
    let salt = rng::array::<META_SALT_LEN>()?;
    encrypt_metadata_with(vk, entry_id, version_id, meta, &salt)
}

/// [`encrypt_metadata`] with a fixed salt, for test vectors.
#[cfg(any(test, feature = "hazmat"))]
pub fn encrypt_metadata_derand(
    vk: &Key,
    entry_id: &Id,
    version_id: &Id,
    meta: &Metadata,
    salt: &[u8; META_SALT_LEN],
) -> Result<Vec<u8>> {
    encrypt_metadata_with(vk, entry_id, version_id, meta, salt)
}

pub(crate) fn encrypt_metadata_with(
    vk: &Key,
    entry_id: &Id,
    version_id: &Id,
    meta: &Metadata,
    salt: &[u8; META_SALT_LEN],
) -> Result<Vec<u8>> {
    let json = zeroize::Zeroizing::new(meta.to_json()?);
    let sealed = aes_gcm_encrypt(
        &metadata_key(vk, salt),
        &META_NONCE,
        &json,
        &meta_associated_data(entry_id, version_id),
    )?;
    let mut out = Vec::with_capacity(META_SALT_LEN + sealed.len());
    out.extend_from_slice(salt);
    out.extend_from_slice(&sealed);
    Ok(out)
}

/// Decrypt and parse metadata.
pub fn decrypt_metadata(
    vk: &Key,
    entry_id: &Id,
    version_id: &Id,
    enc_meta: &[u8],
    rendition: bool,
) -> Result<Metadata> {
    if !(MIN_ENC_META_LEN..=MAX_ENC_META_LEN).contains(&enc_meta.len()) {
        return Err(Error::Malformed);
    }
    let (salt, sealed) = enc_meta.split_at(META_SALT_LEN);
    let salt: &[u8; META_SALT_LEN] = salt.try_into().map_err(|_| Error::Malformed)?;
    let json = aes_gcm_decrypt(
        &metadata_key(vk, salt),
        &META_NONCE,
        sealed,
        &meta_associated_data(entry_id, version_id),
    )?;
    Metadata::from_json(&json, rendition)
}

mod hex32 {
    use alloc::string::String;

    use serde::de::Error as _;
    use serde::{Deserialize, Deserializer, Serializer};

    const HEX: &[u8; 16] = b"0123456789abcdef";

    pub fn serialize<S: Serializer>(value: &[u8; 32], s: S) -> Result<S::Ok, S::Error> {
        let mut out = String::with_capacity(64);
        for b in value {
            out.push(HEX[(b >> 4) as usize] as char);
            out.push(HEX[(b & 15) as usize] as char);
        }
        s.serialize_str(&out)
    }

    pub fn deserialize<'de, D: Deserializer<'de>>(d: D) -> Result<[u8; 32], D::Error> {
        let text = String::deserialize(d)?;
        let bytes = text.as_bytes();
        if bytes.len() != 64 {
            return Err(D::Error::custom("sha256 must be 64 hex digits"));
        }
        let mut out = [0u8; 32];
        for (i, pair) in bytes.chunks(2).enumerate() {
            let hi = value(pair[0]).ok_or_else(|| D::Error::custom("bad hex"))?;
            let lo = value(pair[1]).ok_or_else(|| D::Error::custom("bad hex"))?;
            out[i] = (hi << 4) | lo;
        }
        Ok(out)
    }

    // Lowercase only, so there's one encoding.
    fn value(c: u8) -> Option<u8> {
        match c {
            b'0'..=b'9' => Some(c - b'0'),
            b'a'..=b'f' => Some(c - b'a' + 10),
            _ => None,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::string::ToString;
    use std::vec;

    fn file() -> Metadata {
        Metadata::File(FileMeta {
            mime: "text/plain; charset=utf-8".into(),
            mtime: -5,
            name: "Notes \"draft\".txt".into(),
            path: vec!["Work".into(), "2026".into()],
            sha256: [0xab; 32],
            size: 1234,
        })
    }

    #[test]
    fn canonical_json() {
        let json = file().to_json().unwrap();
        let text = core::str::from_utf8(&json).unwrap();
        assert_eq!(
            text,
            "{\"mime\":\"text/plain; charset=utf-8\",\"mtime\":-5,\"name\":\"Notes \\\"draft\\\".txt\",\
             \"path\":[\"Work\",\"2026\"],\"sha256\":\"abababababababababababababababababababababababababababababababab\",\
             \"size\":1234}"
        );
        assert_eq!(Metadata::from_json(&json, false).unwrap(), file());
        let r = Metadata::Rendition(RenditionMeta {
            height: 256,
            mime: "image/webp".into(),
            rendition: "thumb".into(),
            width: 192,
        });
        let rj = r.to_json().unwrap();
        assert_eq!(
            core::str::from_utf8(&rj).unwrap(),
            "{\"height\":256,\"mime\":\"image/webp\",\"rendition\":\"thumb\",\"width\":192}"
        );
        assert_eq!(Metadata::from_json(&rj, true).unwrap(), r);
        assert_eq!(Metadata::from_json(&rj, false), Err(Error::InvalidMetadata));
    }

    #[test]
    fn non_canonical_json_is_refused() {
        let good = core::str::from_utf8(&file().to_json().unwrap())
            .unwrap()
            .to_string();
        let bad = [
            good.replacen("{\"mime\"", "{ \"mime\"", 1),
            good.replacen("\"size\":1234", "\"size\":1234.0", 1),
            good.replacen("\"size\":1234", "\"size\":1.234e3", 1),
            good.replacen("ababab", "ABABAB", 1),
            good.replacen("\"Work\"", "\"W\\u006frk\"", 1),
            good.replacen("}", ",\"extra\":1}", 1),
            good.replacen("}", ",\"size\":1234}", 1),
            good.replacen(",\"size\":1234", "", 1),
            good.replacen(
                "{\"mime\":\"text/plain; charset=utf-8\",\"mtime\":-5,",
                "{\"mtime\":-5,\"mime\":\"text/plain; charset=utf-8\",",
                1,
            ),
            good.replacen("Notes", "a/b", 1),
            good.replacen("\"Work\"", "\"..\"", 1),
            good.clone() + " ",
        ];
        for b in bad {
            assert_ne!(b, good);
            assert_eq!(
                Metadata::from_json(b.as_bytes(), false),
                Err(Error::InvalidMetadata),
                "{b}"
            );
        }
    }

    #[test]
    fn encrypted_metadata_is_bound_to_ids() {
        let vk = Key::from_bytes([1; 32]);
        let e = Id::from_bytes([2; 16]);
        let v = Id::from_bytes([3; 16]);
        let enc = encrypt_metadata(&vk, &e, &v, &file()).unwrap();
        assert_eq!(enc.len(), file().to_json().unwrap().len() + 32);
        assert_eq!(decrypt_metadata(&vk, &e, &v, &enc, false).unwrap(), file());
        // A fresh salt each time: the same version key never encrypts twice
        // under one metadata key.
        let again = encrypt_metadata(&vk, &e, &v, &file()).unwrap();
        assert_ne!(enc[..META_SALT_LEN], again[..META_SALT_LEN]);
        assert_ne!(enc, again);
        let fixed = encrypt_metadata_derand(&vk, &e, &v, &file(), &[5; 16]).unwrap();
        assert_eq!(fixed[..META_SALT_LEN], [5; 16]);
        assert_eq!(
            fixed,
            encrypt_metadata_derand(&vk, &e, &v, &file(), &[5; 16]).unwrap()
        );
        let mut salted = fixed.clone();
        salted[0] ^= 1;
        assert_eq!(
            decrypt_metadata(&vk, &e, &v, &salted, false),
            Err(Error::Decrypt)
        );
        assert_eq!(
            decrypt_metadata(&vk, &e, &v, &fixed[..MIN_ENC_META_LEN - 1], false),
            Err(Error::Malformed)
        );
        assert_eq!(
            decrypt_metadata(&vk, &v, &e, &enc, false),
            Err(Error::Decrypt)
        );
        assert_eq!(
            decrypt_metadata(&Key::from_bytes([9; 32]), &e, &v, &enc, false),
            Err(Error::Decrypt)
        );
    }
}
