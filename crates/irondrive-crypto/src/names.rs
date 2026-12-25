//! Encrypted names (§6.1) and name MACs (§6.2).
//!
//! ```text
//! enc_name = salt (16) ‖ nonce (12) ‖ AES-256-GCM(key, nonce, padded name, ad) (32·k + 16)
//! key      = HKDF(parent folder key version, salt, "irondrive/v1/name")
//! ad       = entry_id ‖ parent_id ‖ parent_key_version
//! padded   = NFC(name) as UTF-8, then zero bytes up to a multiple of 32
//!
//! name key = HKDF(first key version of the folder, "", "irondrive/v1/name-mac")
//! name_mac = HMAC-SHA256(name key, "irondrive/v1/name-mac" ‖ len ‖ NFC(name))
//! ```
//!
//! A name is 1 to 255 bytes of UTF-8 in NFC, without control characters or
//! `/`, and isn't `.` or `..`. Since names never contain a zero byte, the
//! zero padding is unambiguous. Names are case-sensitive.

use alloc::string::String;
use alloc::vec::Vec;

use hmac::{Hmac, KeyInit, Mac};
use sha2::Sha256;
use unicode_normalization::{is_nfc, UnicodeNormalization};
use zeroize::Zeroizing;

use crate::encode::{labels, Encoder, Id};
use crate::kdf::hkdf;
use crate::keys::Key;
use crate::wrap::{aes_gcm_decrypt, aes_gcm_encrypt, NONCE_LEN, TAG_LEN};
use crate::{rng, Error, Result};

/// Longest name in bytes (after NFC).
pub const MAX_NAME_LEN: usize = 255;
/// Names are padded to a multiple of this.
pub const NAME_BLOCK: usize = 32;
/// Length of the salt in `enc_name`.
pub const NAME_SALT_LEN: usize = 16;
const PREFIX_LEN: usize = NAME_SALT_LEN + NONCE_LEN;
/// Shortest `enc_name`.
pub const MIN_ENC_NAME_LEN: usize = PREFIX_LEN + NAME_BLOCK + TAG_LEN;
/// Longest `enc_name`.
pub const MAX_ENC_NAME_LEN: usize = PREFIX_LEN + 256 + TAG_LEN;

/// Where an encrypted name belongs. Bound as associated data.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct NameContext {
    /// The entry the name belongs to.
    pub entry_id: Id,
    /// The folder it's in.
    pub parent_id: Id,
    /// The key version of the folder key that encrypts it.
    pub parent_key_version: u32,
}

impl NameContext {
    fn associated_data(&self) -> [u8; 36] {
        let mut ad = [0u8; 36];
        ad[..16].copy_from_slice(self.entry_id.as_bytes());
        ad[16..32].copy_from_slice(self.parent_id.as_bytes());
        ad[32..].copy_from_slice(&self.parent_key_version.to_be_bytes());
        ad
    }
}

/// The NFC form of a name, or [`Error::InvalidName`] if it isn't allowed.
pub fn normalize_name(name: &str) -> Result<String> {
    let nfc: String = name.nfc().collect();
    check_name(&nfc)?;
    Ok(nfc)
}

/// Whether a name is allowed as it is (already NFC).
pub fn check_name(name: &str) -> Result<()> {
    let ok = !name.is_empty()
        && name.len() <= MAX_NAME_LEN
        && name != "."
        && name != ".."
        && !name.chars().any(|c| c.is_control() || c == '/')
        && is_nfc(name);
    if ok {
        Ok(())
    } else {
        Err(Error::InvalidName)
    }
}

/// Encrypt a name under a folder key version.
pub fn encrypt_name(folder_key: &Key, ctx: &NameContext, name: &str) -> Result<Vec<u8>> {
    let salt = rng::array::<NAME_SALT_LEN>()?;
    let nonce = rng::array::<NONCE_LEN>()?;
    encrypt_name_with(folder_key, ctx, name, &salt, &nonce)
}

/// [`encrypt_name`] with a fixed salt and nonce, for test vectors.
#[cfg(any(test, feature = "hazmat"))]
pub fn encrypt_name_derand(
    folder_key: &Key,
    ctx: &NameContext,
    name: &str,
    salt: &[u8; NAME_SALT_LEN],
    nonce: &[u8; NONCE_LEN],
) -> Result<Vec<u8>> {
    encrypt_name_with(folder_key, ctx, name, salt, nonce)
}

fn encrypt_name_with(
    folder_key: &Key,
    ctx: &NameContext,
    name: &str,
    salt: &[u8; NAME_SALT_LEN],
    nonce: &[u8; NONCE_LEN],
) -> Result<Vec<u8>> {
    let name = Zeroizing::new(normalize_name(name)?);
    let padded_len = name.len().div_ceil(NAME_BLOCK) * NAME_BLOCK;
    let mut padded = Zeroizing::new(Vec::with_capacity(padded_len));
    padded.extend_from_slice(name.as_bytes());
    padded.resize(padded_len, 0);
    let key = name_key(folder_key, salt);
    let sealed = aes_gcm_encrypt(&key, nonce, &padded, &ctx.associated_data())?;
    let mut out = Vec::with_capacity(PREFIX_LEN + sealed.len());
    out.extend_from_slice(salt);
    out.extend_from_slice(nonce);
    out.extend_from_slice(&sealed);
    Ok(out)
}

/// Decrypt a name. Anything that isn't an allowed NFC name with minimal
/// zero padding is refused.
pub fn decrypt_name(folder_key: &Key, ctx: &NameContext, enc_name: &[u8]) -> Result<String> {
    let len = enc_name.len();
    if !(MIN_ENC_NAME_LEN..=MAX_ENC_NAME_LEN).contains(&len)
        || !(len - PREFIX_LEN - TAG_LEN).is_multiple_of(NAME_BLOCK)
    {
        return Err(Error::Malformed);
    }
    let salt: [u8; NAME_SALT_LEN] = enc_name[..16].try_into().map_err(|_| Error::Malformed)?;
    let nonce: [u8; NONCE_LEN] = enc_name[16..28].try_into().map_err(|_| Error::Malformed)?;
    let key = name_key(folder_key, &salt);
    let padded = aes_gcm_decrypt(
        &key,
        &nonce,
        &enc_name[PREFIX_LEN..],
        &ctx.associated_data(),
    )?;
    let end = padded.iter().rposition(|&b| b != 0).map_or(0, |i| i + 1);
    if padded.len() - end >= NAME_BLOCK {
        return Err(Error::InvalidName);
    }
    let name = core::str::from_utf8(&padded[..end]).map_err(|_| Error::InvalidName)?;
    check_name(name)?;
    Ok(String::from(name))
}

fn name_key(folder_key: &Key, salt: &[u8; NAME_SALT_LEN]) -> Key {
    hkdf(folder_key.as_bytes(), salt, &[labels::NAME.as_bytes()])
}

/// The name-MAC key of a folder, from the folder's first key version. It
/// doesn't rotate, so MACs in a folder stay comparable.
pub fn name_mac_key(first_folder_key: &Key) -> Key {
    hkdf(
        first_folder_key.as_bytes(),
        b"",
        &[labels::NAME_MAC.as_bytes()],
    )
}

/// The name MAC the server uses for uniqueness inside a folder.
pub fn name_mac(name_mac_key: &Key, name: &str) -> Result<[u8; 32]> {
    let name = Zeroizing::new(normalize_name(name)?);
    let input = Zeroizing::new(
        Encoder::new(labels::NAME_MAC)
            .var(name.as_bytes())?
            .finish(),
    );
    let mut mac = <Hmac<Sha256> as KeyInit>::new_from_slice(name_mac_key.as_bytes())
        .map_err(|_| Error::Malformed)?;
    mac.update(&input);
    Ok(mac.finalize().into_bytes().into())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn ctx() -> NameContext {
        NameContext {
            entry_id: Id::from_bytes([1; 16]),
            parent_id: Id::from_bytes([2; 16]),
            parent_key_version: 3,
        }
    }

    #[test]
    fn names_round_trip_with_padding() {
        let key = Key::from_bytes([4; 32]);
        for (name, padded) in [
            ("a", 32),
            (&"x".repeat(32)[..], 32),
            (&"x".repeat(33)[..], 64),
        ] {
            let enc = encrypt_name(&key, &ctx(), name).unwrap();
            assert_eq!(enc.len(), 28 + padded + 16);
            assert_eq!(decrypt_name(&key, &ctx(), &enc).unwrap(), name);
        }
        let long = "y".repeat(255);
        let enc = encrypt_name(&key, &ctx(), &long).unwrap();
        assert_eq!(enc.len(), MAX_ENC_NAME_LEN);
        assert_eq!(decrypt_name(&key, &ctx(), &enc).unwrap(), long);
    }

    #[test]
    fn names_are_normalized_and_checked() {
        let key = Key::from_bytes([4; 32]);
        let enc = encrypt_name(&key, &ctx(), "cafe\u{301}.txt").unwrap();
        assert_eq!(decrypt_name(&key, &ctx(), &enc).unwrap(), "caf\u{e9}.txt");
        let too_long = "z".repeat(256);
        for bad in [
            "",
            ".",
            "..",
            "a/b",
            "a\0b",
            "a\nb",
            "\u{7f}",
            too_long.as_str(),
        ] {
            assert_eq!(
                encrypt_name(&key, &ctx(), bad),
                Err(Error::InvalidName),
                "{bad:?}"
            );
        }
        assert!(normalize_name("..a").is_ok());
        assert!(normalize_name("a\\b").is_ok());
    }

    #[test]
    fn names_are_bound_to_their_place() {
        let key = Key::from_bytes([4; 32]);
        let enc = encrypt_name_derand(&key, &ctx(), "report.pdf", &[5; 16], &[6; 12]).unwrap();
        let mut moved = ctx();
        moved.parent_id = Id::from_bytes([9; 16]);
        assert_eq!(decrypt_name(&key, &moved, &enc), Err(Error::Decrypt));
        let mut renamed = ctx();
        renamed.entry_id = Id::from_bytes([9; 16]);
        assert_eq!(decrypt_name(&key, &renamed, &enc), Err(Error::Decrypt));
        let mut older = ctx();
        older.parent_key_version = 2;
        assert_eq!(decrypt_name(&key, &older, &enc), Err(Error::Decrypt));
        assert_eq!(
            decrypt_name(&key, &ctx(), &enc[..enc.len() - 1]),
            Err(Error::Malformed)
        );
    }

    #[test]
    fn excess_padding_is_refused() {
        // A writer that pads "a" to 64 bytes: authentic, but not minimal.
        let key = Key::from_bytes([4; 32]);
        let salt = [5u8; 16];
        let nonce = [6u8; 12];
        let mut padded = [0u8; 64];
        padded[0] = b'a';
        let sealed = aes_gcm_encrypt(
            &name_key(&key, &salt),
            &nonce,
            &padded,
            &ctx().associated_data(),
        )
        .unwrap();
        let enc = [&salt[..], &nonce[..], &sealed[..]].concat();
        assert_eq!(decrypt_name(&key, &ctx(), &enc), Err(Error::InvalidName));
    }

    #[test]
    fn name_macs() {
        let mac_key = name_mac_key(&Key::from_bytes([7; 32]));
        let a = name_mac(&mac_key, "Photos").unwrap();
        assert_eq!(a, name_mac(&mac_key, "Photos").unwrap());
        assert_ne!(a, name_mac(&mac_key, "photos").unwrap());
        assert_eq!(
            name_mac(&mac_key, "cafe\u{301}").unwrap(),
            name_mac(&mac_key, "caf\u{e9}").unwrap()
        );
        let other = name_mac_key(&Key::from_bytes([8; 32]));
        assert_ne!(a, name_mac(&other, "Photos").unwrap());
        assert_eq!(name_mac(&mac_key, ""), Err(Error::InvalidName));
    }
}
