//! Symmetric key wraps (§4.6).
//!
//! `wrap = salt (16) ‖ nonce (12) ‖ ciphertext (32) ‖ tag (16)`, 76 bytes.
//! The wrap key is `HKDF(ikm = parent key, salt, "irondrive/v1/wrap")`, and
//! the associated data is
//! `kind ‖ child_id ‖ child_key_version ‖ parent_id ‖ parent_key_version`, so
//! the server can't move a wrap to another node or key version.
//!
//! With the `verify` feature alone, only the kinds, contexts and lengths are
//! here.

#[cfg(feature = "client")]
use aes_gcm::aead::consts::U12;
#[cfg(feature = "client")]
use aes_gcm::aead::{Aead, Payload};
#[cfg(feature = "client")]
use aes_gcm::{Aes256Gcm, KeyInit, Nonce};
#[cfg(feature = "client")]
use zeroize::Zeroizing;

#[cfg(feature = "client")]
use crate::encode::labels;
use crate::encode::{Id, ID_LEN};
#[cfg(feature = "client")]
use crate::kdf::hkdf;
#[cfg(feature = "client")]
use crate::keys::{Key, KEY_LEN};
#[cfg(feature = "client")]
use crate::rng;
use crate::{Error, Result};

/// Length of a wrap.
pub const WRAP_LEN: usize = 76;
/// Length of the wrap salt.
pub const WRAP_SALT_LEN: usize = 16;
/// Length of an AES-GCM nonce.
pub const NONCE_LEN: usize = 12;
/// Length of an AES-GCM tag.
pub const TAG_LEN: usize = 16;
/// Length of the associated data of a wrap.
pub const WRAP_AD_LEN: usize = 1 + ID_LEN + 4 + ID_LEN + 4;

/// What a wrap holds and under what. The kind goes into the associated
/// data, so a wrap of one kind can't be passed off as another.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(u8)]
pub enum WrapKind {
    /// A version key under a file key version. Child: the version ID, key
    /// version 0. Parent: the entry ID and file key version (§5.2).
    VersionKey = 1,
    /// A node key version under a version of the parent's key (§4.3, §5.2).
    NodeKey = 2,
    /// A rendition key under its version key. Child: the rendition ID, key
    /// version 0. Parent: the version ID, key version 0 (§5.2, §16.1).
    RenditionKey = 3,
    /// A link key under the link's key-encryption key. Child and parent: the
    /// link ID (§13.1).
    LinkKey = 4,
    /// A version or folder key under a snapshot link's key (§13.2).
    SnapshotItem = 5,
    /// The account root key under the password-slot key. Child: the user ID
    /// and the ARK version. Parent: the slot ID and the KDF version (§4.1).
    PasswordSlot = 6,
    /// The account's Ed25519 seed under the ARK. Child: the user ID and the
    /// bundle's key version. Parent: the user ID and the ARK version (§4.2).
    AccountSigningSeed = 7,
    /// The account's X-Wing seed under the ARK, with the same IDs as
    /// [`WrapKind::AccountSigningSeed`] (§4.2).
    AccountKemSeed = 8,
}

impl WrapKind {
    /// The kind from its byte.
    pub fn from_u8(value: u8) -> Result<Self> {
        Ok(match value {
            1 => WrapKind::VersionKey,
            2 => WrapKind::NodeKey,
            3 => WrapKind::RenditionKey,
            4 => WrapKind::LinkKey,
            5 => WrapKind::SnapshotItem,
            6 => WrapKind::PasswordSlot,
            7 => WrapKind::AccountSigningSeed,
            8 => WrapKind::AccountKemSeed,
            _ => return Err(Error::UnsupportedFormat),
        })
    }
}

/// Where a wrap belongs. All of it is bound as associated data.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct WrapContext {
    /// What the wrap holds.
    pub kind: WrapKind,
    /// The node, version, rendition, link or user whose key is wrapped.
    pub child_id: Id,
    /// The key version of the child.
    pub child_key_version: u32,
    /// The node (or slot, or link) whose key wraps it.
    pub parent_id: Id,
    /// The key version of the parent.
    pub parent_key_version: u32,
}

impl WrapContext {
    /// `kind ‖ child_id ‖ child_key_version ‖ parent_id ‖ parent_key_version`.
    pub fn associated_data(&self) -> [u8; WRAP_AD_LEN] {
        let mut ad = [0u8; WRAP_AD_LEN];
        ad[0] = self.kind as u8;
        ad[1..17].copy_from_slice(self.child_id.as_bytes());
        ad[17..21].copy_from_slice(&self.child_key_version.to_be_bytes());
        ad[21..37].copy_from_slice(self.parent_id.as_bytes());
        ad[37..41].copy_from_slice(&self.parent_key_version.to_be_bytes());
        ad
    }
}

/// Wrap `child` under `parent` with a random salt and nonce.
#[cfg(feature = "client")]
pub fn wrap(parent: &Key, child: &Key, ctx: &WrapContext) -> Result<[u8; WRAP_LEN]> {
    let salt = rng::array::<WRAP_SALT_LEN>()?;
    let nonce = rng::array::<NONCE_LEN>()?;
    wrap_with(parent, child, ctx, &salt, &nonce)
}

/// [`wrap`] with a fixed salt and nonce, for test vectors.
#[cfg(all(feature = "client", any(test, feature = "hazmat")))]
pub fn wrap_derand(
    parent: &Key,
    child: &Key,
    ctx: &WrapContext,
    salt: &[u8; WRAP_SALT_LEN],
    nonce: &[u8; NONCE_LEN],
) -> Result<[u8; WRAP_LEN]> {
    wrap_with(parent, child, ctx, salt, nonce)
}

#[cfg(feature = "client")]
fn wrap_with(
    parent: &Key,
    child: &Key,
    ctx: &WrapContext,
    salt: &[u8; WRAP_SALT_LEN],
    nonce: &[u8; NONCE_LEN],
) -> Result<[u8; WRAP_LEN]> {
    let ad = ctx.associated_data();
    let sealed = aes_gcm_encrypt(&wrap_key(parent, salt), nonce, child.as_bytes(), &ad)?;
    let mut out = [0u8; WRAP_LEN];
    out[..16].copy_from_slice(salt);
    out[16..28].copy_from_slice(nonce);
    out[28..].copy_from_slice(&sealed);
    Ok(out)
}

/// Open a wrap. A wrong parent key, a changed wrap or a different context
/// all give [`Error::Decrypt`].
#[cfg(feature = "client")]
pub fn unwrap(parent: &Key, wrapped: &[u8], ctx: &WrapContext) -> Result<Key> {
    if wrapped.len() != WRAP_LEN {
        return Err(Error::Malformed);
    }
    let salt: [u8; WRAP_SALT_LEN] = wrapped[..16].try_into().map_err(|_| Error::Malformed)?;
    let nonce: [u8; NONCE_LEN] = wrapped[16..28].try_into().map_err(|_| Error::Malformed)?;
    let ad = ctx.associated_data();
    let plain = aes_gcm_decrypt(&wrap_key(parent, &salt), &nonce, &wrapped[28..], &ad)?;
    Key::from_slice(&plain)
}

#[cfg(feature = "client")]
fn wrap_key(parent: &Key, salt: &[u8; WRAP_SALT_LEN]) -> Key {
    hkdf(parent.as_bytes(), salt, &[labels::WRAP.as_bytes()])
}

/// AES-256-GCM encryption, returning `ciphertext ‖ tag`.
#[cfg(feature = "client")]
pub(crate) fn aes_gcm_encrypt(
    key: &Key,
    nonce: &[u8; NONCE_LEN],
    plaintext: &[u8],
    aad: &[u8],
) -> Result<alloc::vec::Vec<u8>> {
    let cipher = Aes256Gcm::new_from_slice(key.as_bytes()).map_err(|_| Error::Malformed)?;
    let nonce = Nonce::<U12>::from(*nonce);
    cipher
        .encrypt(
            &nonce,
            Payload {
                msg: plaintext,
                aad,
            },
        )
        .map_err(|_| Error::Malformed)
}

/// AES-256-GCM decryption of `ciphertext ‖ tag`. The plaintext is wiped when
/// dropped.
#[cfg(feature = "client")]
pub(crate) fn aes_gcm_decrypt(
    key: &Key,
    nonce: &[u8; NONCE_LEN],
    ciphertext: &[u8],
    aad: &[u8],
) -> Result<Zeroizing<alloc::vec::Vec<u8>>> {
    if ciphertext.len() < TAG_LEN {
        return Err(Error::Malformed);
    }
    let cipher = Aes256Gcm::new_from_slice(key.as_bytes()).map_err(|_| Error::Malformed)?;
    let nonce = Nonce::<U12>::from(*nonce);
    cipher
        .decrypt(
            &nonce,
            Payload {
                msg: ciphertext,
                aad,
            },
        )
        .map(Zeroizing::new)
        .map_err(|_| Error::Decrypt)
}

#[cfg(feature = "client")]
const _: () = assert!(WRAP_LEN == WRAP_SALT_LEN + NONCE_LEN + KEY_LEN + TAG_LEN);
const _: () = assert!(WRAP_LEN == crate::format::chain::CHAIN_WRAP_LEN);

#[cfg(all(test, feature = "client"))]
mod tests {
    use super::*;

    fn ctx() -> WrapContext {
        WrapContext {
            kind: WrapKind::NodeKey,
            child_id: Id::from_bytes([1; 16]),
            child_key_version: 2,
            parent_id: Id::from_bytes([3; 16]),
            parent_key_version: 4,
        }
    }

    #[test]
    fn wraps_round_trip() {
        let parent = Key::generate().unwrap();
        let child = Key::generate().unwrap();
        let w = wrap(&parent, &child, &ctx()).unwrap();
        assert_eq!(unwrap(&parent, &w, &ctx()).unwrap(), child);
        // Random salt and nonce: two wraps of the same key differ.
        assert_ne!(w, wrap(&parent, &child, &ctx()).unwrap());
    }

    #[test]
    fn wraps_are_bound_to_their_context() {
        let parent = Key::from_bytes([9; 32]);
        let child = Key::from_bytes([8; 32]);
        let w = wrap_derand(&parent, &child, &ctx(), &[1; 16], &[2; 12]).unwrap();
        let mut moved = [ctx(); 5];
        moved[0].kind = WrapKind::VersionKey;
        moved[1].child_id = Id::from_bytes([5; 16]);
        moved[2].child_key_version = 3;
        moved[3].parent_id = Id::from_bytes([5; 16]);
        moved[4].parent_key_version = 5;
        for other in moved {
            assert_eq!(unwrap(&parent, &w, &other), Err(Error::Decrypt));
        }
        assert_eq!(
            unwrap(&Key::from_bytes([7; 32]), &w, &ctx()),
            Err(Error::Decrypt)
        );
        for i in 0..WRAP_LEN {
            let mut bad = w;
            bad[i] ^= 1;
            assert_eq!(
                unwrap(&parent, &bad, &ctx()),
                Err(Error::Decrypt),
                "bit in byte {i}"
            );
        }
        assert_eq!(unwrap(&parent, &w[..75], &ctx()), Err(Error::Malformed));
    }

    #[test]
    fn associated_data_layout() {
        let ad = ctx().associated_data();
        assert_eq!(ad[0], 2);
        assert_eq!(&ad[1..17], &[1; 16]);
        assert_eq!(&ad[17..21], &[0, 0, 0, 2]);
        assert_eq!(&ad[21..37], &[3; 16]);
        assert_eq!(&ad[37..41], &[0, 0, 0, 4]);
        for k in 1..=8 {
            assert_eq!(WrapKind::from_u8(k).unwrap() as u8, k);
        }
        assert_eq!(WrapKind::from_u8(0), Err(Error::UnsupportedFormat));
        assert_eq!(WrapKind::from_u8(9), Err(Error::UnsupportedFormat));
    }
}
