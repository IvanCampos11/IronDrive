//! Account keys (§4.2).
//!
//! Every account has an Ed25519 signing key and an X-Wing key pair, made from
//! two random 32-byte seeds. The ARK encrypts both seeds as two wraps (§4.6):
//!
//! ```text
//! enc_private = wrap(kind 7, Ed25519 seed) ‖ wrap(kind 8, X-Wing seed)
//! ```
//!
//! 152 bytes. Both wraps have child = user ID and the bundle's key version,
//! and parent = user ID and the ARK version, so the server can't hand one
//! account's or one key version's seeds out as another's. The public keys go
//! into the signed public bundle ([`PublicBundle`]).

use crate::encode::Id;
use crate::keys::Key;
use crate::records::{PublicBundle, PublicKeys};
use crate::seal::KemSecretKey;
use crate::sign::{SigningKey, SIGNATURE_LEN};
use crate::wrap::{self, WrapContext, WrapKind, WRAP_LEN};
use crate::{Error, Result};

/// Length of `enc_private`.
pub const ENC_PRIVATE_LEN: usize = 2 * WRAP_LEN;

/// An account's private keys.
pub struct AccountKeys {
    sig_seed: Key,
    signing: SigningKey,
    kem: KemSecretKey,
}

impl AccountKeys {
    /// New random keys.
    pub fn generate() -> Result<Self> {
        Self::from_seeds(Key::generate()?, Key::generate()?)
    }

    /// The keys for two seeds.
    pub fn from_seeds(sig_seed: Key, kem_seed: Key) -> Result<Self> {
        let signing = SigningKey::from_seed(&sig_seed);
        let kem = KemSecretKey::from_seed(kem_seed)?;
        Ok(AccountKeys {
            sig_seed,
            signing,
            kem,
        })
    }

    /// The signing key.
    pub fn signing(&self) -> &SigningKey {
        &self.signing
    }

    /// The X-Wing key pair.
    pub fn kem(&self) -> &KemSecretKey {
        &self.kem
    }

    /// The public keys.
    pub fn public_keys(&self) -> PublicKeys {
        PublicKeys {
            sig: self.signing.verifying_key(),
            kem: self.kem.public_key().clone(),
        }
    }

    /// The public bundle for these keys.
    pub fn bundle(&self, user_id: &Id, key_version: u32, created_at: u64) -> PublicBundle {
        PublicBundle {
            user_id: *user_id,
            key_version,
            keys: self.public_keys(),
            created_at,
        }
    }

    /// Sign a bundle with these keys. A bundle carries a signature by its own
    /// key; [`PublicBundle::verify`] checks it.
    pub fn sign_bundle(&self, bundle: &PublicBundle) -> [u8; SIGNATURE_LEN] {
        self.signing.sign(&bundle.encode())
    }

    /// Encrypt both seeds under the ARK: `enc_private`.
    pub fn wrap(
        &self,
        ark: &Key,
        user_id: &Id,
        key_version: u32,
        ark_version: u32,
    ) -> Result<[u8; ENC_PRIVATE_LEN]> {
        let ctx = |kind| private_key_context(kind, user_id, key_version, ark_version);
        let sig = wrap::wrap(ark, &self.sig_seed, &ctx(WrapKind::AccountSigningSeed))?;
        let kem = wrap::wrap(ark, self.kem.seed(), &ctx(WrapKind::AccountKemSeed))?;
        let mut out = [0u8; ENC_PRIVATE_LEN];
        out[..WRAP_LEN].copy_from_slice(&sig);
        out[WRAP_LEN..].copy_from_slice(&kem);
        Ok(out)
    }

    /// Open `enc_private` with the ARK. A wrong ARK, a changed wrap or other
    /// IDs give [`Error::Decrypt`]. Callers compare
    /// [`AccountKeys::public_keys`] with the bundle they trust.
    pub fn open(
        ark: &Key,
        user_id: &Id,
        key_version: u32,
        ark_version: u32,
        enc_private: &[u8],
    ) -> Result<Self> {
        if enc_private.len() != ENC_PRIVATE_LEN {
            return Err(Error::Malformed);
        }
        let ctx = |kind| private_key_context(kind, user_id, key_version, ark_version);
        let sig_seed = wrap::unwrap(
            ark,
            &enc_private[..WRAP_LEN],
            &ctx(WrapKind::AccountSigningSeed),
        )?;
        let kem_seed = wrap::unwrap(
            ark,
            &enc_private[WRAP_LEN..],
            &ctx(WrapKind::AccountKemSeed),
        )?;
        Self::from_seeds(sig_seed, kem_seed)
    }
}

/// The wrap context of one of the two seeds in `enc_private`.
pub fn private_key_context(
    kind: WrapKind,
    user_id: &Id,
    key_version: u32,
    ark_version: u32,
) -> WrapContext {
    WrapContext {
        kind,
        child_id: *user_id,
        child_key_version: key_version,
        parent_id: *user_id,
        parent_key_version: ark_version,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const USER: Id = Id::from_bytes([1; 16]);

    #[test]
    fn private_keys_round_trip_and_bind_their_ids() {
        let keys =
            AccountKeys::from_seeds(Key::from_bytes([2; 32]), Key::from_bytes([3; 32])).unwrap();
        let ark = Key::from_bytes([4; 32]);
        let enc = keys.wrap(&ark, &USER, 1, 1).unwrap();
        let opened = AccountKeys::open(&ark, &USER, 1, 1, &enc).unwrap();
        assert_eq!(opened.public_keys(), keys.public_keys());

        let other = Id::from_bytes([5; 16]);
        for (user, kv, av) in [(&other, 1, 1), (&USER, 2, 1), (&USER, 1, 2)] {
            assert!(matches!(
                AccountKeys::open(&ark, user, kv, av, &enc),
                Err(Error::Decrypt)
            ));
        }
        assert!(matches!(
            AccountKeys::open(&Key::from_bytes([6; 32]), &USER, 1, 1, &enc),
            Err(Error::Decrypt)
        ));
        // The two halves can't be swapped.
        let mut swapped = [0u8; ENC_PRIVATE_LEN];
        swapped[..WRAP_LEN].copy_from_slice(&enc[WRAP_LEN..]);
        swapped[WRAP_LEN..].copy_from_slice(&enc[..WRAP_LEN]);
        assert!(matches!(
            AccountKeys::open(&ark, &USER, 1, 1, &swapped),
            Err(Error::Decrypt)
        ));
        assert!(matches!(
            AccountKeys::open(&ark, &USER, 1, 1, &enc[..151]),
            Err(Error::Malformed)
        ));
    }

    #[test]
    fn bundles_are_signed_by_their_own_key() {
        let keys = AccountKeys::generate().unwrap();
        let bundle = keys.bundle(&USER, 1, 1_700_000_000);
        let sig = keys.sign_bundle(&bundle);
        bundle.verify(&sig).unwrap();
        let mut later = bundle.clone();
        later.key_version = 2;
        assert_eq!(later.verify(&sig), Err(Error::BadSignature));
    }
}
