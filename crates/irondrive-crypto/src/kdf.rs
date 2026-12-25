//! Key derivation: HKDF-SHA256 subkeys (§4.5) and the password KDF (§11.3).

use alloc::string::String;

use argon2::{Algorithm, Argon2, Params, Version};
use hkdf::Hkdf;
use sha2::Sha256;
use unicode_normalization::UnicodeNormalization;
use zeroize::Zeroizing;

use crate::encode::labels;
use crate::keys::{Key, KEY_LEN};
use crate::{Error, Result};

/// HKDF-SHA256 with a 32-byte output. `info` is the concatenation of the
/// parts. An empty salt is the same as no salt (RFC 5869).
pub(crate) fn hkdf(ikm: &[u8], salt: &[u8], info: &[&[u8]]) -> Key {
    let hk = Hkdf::<Sha256>::new(Some(salt), ikm);
    let mut out = [0u8; KEY_LEN];
    hk.expand_multi_info(info, &mut out)
        .expect("32 bytes is a valid HKDF-SHA256 output length");
    Key::from_bytes(out)
}

/// Content key of a version: `HKDF(VK, salt = nonce_seed, "irondrive/v1/content")`.
/// For a rendition, pass the rendition key as `vk`.
pub fn content_key(vk: &Key, nonce_seed: &[u8; 32]) -> Key {
    hkdf(vk.as_bytes(), nonce_seed, &[labels::CONTENT.as_bytes()])
}

/// Metadata key of a version: `HKDF(VK, salt, "irondrive/v1/meta")`, with
/// the random salt that starts `enc_meta` (§6.3). For a rendition, pass the
/// rendition key as `vk`.
pub fn metadata_key(vk: &Key, salt: &[u8; 16]) -> Key {
    hkdf(vk.as_bytes(), salt, &[labels::META.as_bytes()])
}

/// Key-commitment key of a version: `HKDF(VK, "", "irondrive/v1/commit")`.
pub fn commitment_key(vk: &Key) -> Key {
    hkdf(vk.as_bytes(), b"", &[labels::COMMIT.as_bytes()])
}

/// The password KDF version this crate implements.
pub const KDF_V1: u8 = 1;
/// KDF v1 memory in KiB (64 MiB).
pub const KDF_V1_MEMORY_KIB: u32 = 64 * 1024;
/// KDF v1 passes.
pub const KDF_V1_PASSES: u32 = 3;
/// KDF v1 lanes.
pub const KDF_V1_LANES: u32 = 1;
/// Length of a KDF salt.
pub const KDF_SALT_LEN: usize = 16;
/// Length of the Argon2id output.
pub const KDF_OUTPUT_LEN: usize = 64;

/// The two keys a password gives (§11.3).
pub struct PasswordKeys {
    /// Sent to the server at login. The server stores an Argon2id hash of it.
    pub auth_key: Key,
    /// Wraps the account root key in the password slot. Never leaves the
    /// client.
    pub slot_key: Key,
}

/// Run KDF v1: Argon2id (64 MiB, t = 3, p = 1) over the NFC form of the
/// password into 64 bytes, then
/// `auth_key = HKDF(out[0..32], "", "irondrive/v1/auth-key")` and
/// `slot_key = HKDF(out[32..64], "", "irondrive/v1/password-slot")`.
///
/// The parameters are fixed per KDF version inside the client, so a server
/// can't lower them. `kdf_version` must be [`KDF_V1`].
pub fn password_keys(kdf_version: u8, password: &str, salt: &[u8]) -> Result<PasswordKeys> {
    if kdf_version != KDF_V1 {
        return Err(Error::UnsupportedFormat);
    }
    if salt.len() != KDF_SALT_LEN {
        return Err(Error::Malformed);
    }
    let params = Params::new(
        KDF_V1_MEMORY_KIB,
        KDF_V1_PASSES,
        KDF_V1_LANES,
        Some(KDF_OUTPUT_LEN),
    )
    .map_err(|_| Error::Malformed)?;
    let argon = Argon2::new(Algorithm::Argon2id, Version::V0x13, params);
    let normalized: Zeroizing<String> = Zeroizing::new(password.nfc().collect());
    let mut out = Zeroizing::new([0u8; KDF_OUTPUT_LEN]);
    argon
        .hash_password_into(normalized.as_bytes(), salt, out.as_mut())
        .map_err(|_| Error::Malformed)?;
    Ok(password_keys_from_kdf_output(&out))
}

/// The HKDF step of [`password_keys`], from the 64-byte Argon2id output.
pub fn password_keys_from_kdf_output(out: &[u8; KDF_OUTPUT_LEN]) -> PasswordKeys {
    PasswordKeys {
        auth_key: hkdf(&out[..32], b"", &[labels::AUTH_KEY.as_bytes()]),
        slot_key: hkdf(&out[32..], b"", &[labels::PASSWORD_SLOT.as_bytes()]),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn hkdf_matches_rfc5869_case_1() {
        // RFC 5869 A.1, first 32 bytes of the OKM.
        let ikm = [0x0bu8; 22];
        let salt: [u8; 13] = core::array::from_fn(|i| i as u8);
        let info: [u8; 10] = core::array::from_fn(|i| 0xf0 + i as u8);
        let okm = hkdf(&ikm, &salt, &[&info[..4], &info[4..]]);
        assert_eq!(
            okm.as_bytes()[..],
            [
                0x3c, 0xb2, 0x5f, 0x25, 0xfa, 0xac, 0xd5, 0x7a, 0x90, 0x43, 0x4f, 0x64, 0xd0, 0x36,
                0x2f, 0x2a, 0x2d, 0x2d, 0x0a, 0x90, 0xcf, 0x1a, 0x5a, 0x4c, 0x5d, 0xb0, 0x2d, 0x56,
                0xec, 0xc4, 0xc5, 0xbf,
            ]
        );
    }

    #[test]
    fn version_subkeys_differ() {
        let vk = Key::from_bytes([3; 32]);
        let seed = [4; 32];
        let keys = [
            content_key(&vk, &seed),
            metadata_key(&vk, &[4; 16]),
            commitment_key(&vk),
        ];
        assert_ne!(keys[0], keys[1]);
        assert_ne!(keys[1], keys[2]);
        assert_ne!(keys[0], keys[2]);
        assert_ne!(keys[0], content_key(&vk, &[5; 32]));
        assert_ne!(keys[1], metadata_key(&vk, &[5; 16]));
    }

    #[test]
    fn password_kdf_checks_version_and_salt() {
        assert!(matches!(
            password_keys(2, "pw", &[0; 16]),
            Err(Error::UnsupportedFormat)
        ));
        assert!(matches!(
            password_keys(KDF_V1, "pw", &[0; 8]),
            Err(Error::Malformed)
        ));
    }

    #[test]
    #[cfg_attr(
        debug_assertions,
        ignore = "64 MiB Argon2id is slow without optimisations"
    )]
    fn password_kdf_normalizes_and_splits() {
        // "é" as one code point and as e + combining accent give the same keys.
        let a = password_keys(KDF_V1, "caf\u{e9}", &[1; 16]).unwrap();
        let b = password_keys(KDF_V1, "cafe\u{301}", &[1; 16]).unwrap();
        assert_eq!(a.auth_key, b.auth_key);
        assert_eq!(a.slot_key, b.slot_key);
        assert_ne!(a.auth_key, a.slot_key);
    }
}
