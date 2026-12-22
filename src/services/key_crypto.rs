//! Key material for user-managed encryption.
//!
//! - Every user has an X25519 key pair. The private half is wrapped by the
//!   master key (`server` tier) or by a key derived from a password
//!   (`failsafe_user` / `pure_user`).
//! - Library and space data keys are *sealed* to a user's public key. Sealing
//!   only needs the public key, so a space can be shared with anyone without
//!   them being online.
//! - Password-protected spaces wrap their data key with a key derived from the
//!   space password instead.
//!
//! Wrapped and sealed blobs are AES-256-GCM, so a wrong password or key shows
//! up as an authentication failure, never as garbage key bytes.

use argon2::{Algorithm, Argon2, Params, Version};
use hkdf::Hkdf;
use sha2::Sha256;
use x25519_dalek::{PublicKey, StaticSecret};
use zeroize::{Zeroize, ZeroizeOnDrop, Zeroizing};

use crate::errors::AppError;
use crate::services::crypto_service::{aes_gcm_unwrap, aes_gcm_wrap};

pub const KEY_LEN: usize = 32;
const SEAL_INFO: &[u8] = b"irondrive/seal/v1";
const WRAPPED_LEN: usize = 12 + KEY_LEN + 16;
const SEALED_LEN: usize = KEY_LEN + WRAPPED_LEN;

/// First byte of every KDF salt: which Argon2 parameters it was made with.
const KDF_V1: u8 = 1;
const SALT_RANDOM_LEN: usize = 16;

/// Argon2id parameters for password-derived keys (v1). Tests use tiny ones so
/// debug builds stay fast; the format is the same.
#[cfg(not(test))]
const KDF_V1_PARAMS: (u32, u32, u32) = (64 * 1024, 3, 1);
#[cfg(test)]
const KDF_V1_PARAMS: (u32, u32, u32) = (256, 1, 1);

/// A user's X25519 private key. Zeroized on drop.
#[derive(Zeroize, ZeroizeOnDrop)]
pub struct UserSecret([u8; KEY_LEN]);

impl UserSecret {
    pub fn generate() -> Self {
        let bytes: [u8; KEY_LEN] = crate::utils::rng::random_array();
        Self(bytes)
    }

    pub fn from_bytes(bytes: [u8; KEY_LEN]) -> Self {
        Self(bytes)
    }

    pub fn as_bytes(&self) -> &[u8; KEY_LEN] {
        &self.0
    }

    pub fn public_key(&self) -> [u8; KEY_LEN] {
        PublicKey::from(&StaticSecret::from(self.0)).to_bytes()
    }
}

fn seal_kek(shared: &[u8; KEY_LEN], eph_pub: &[u8], recipient: &[u8]) -> Zeroizing<[u8; KEY_LEN]> {
    debug_assert_eq!((eph_pub.len(), recipient.len()), (KEY_LEN, KEY_LEN));
    let salt = [eph_pub, recipient].concat();
    let hk = Hkdf::<Sha256>::new(Some(&salt), shared);
    let mut kek = Zeroizing::new([0u8; KEY_LEN]);
    hk.expand(SEAL_INFO, kek.as_mut())
        .expect("32 bytes is a valid HKDF-SHA256 output length");
    kek
}

fn public_key_from(bytes: &[u8]) -> Result<PublicKey, AppError> {
    let arr: [u8; KEY_LEN] = bytes
        .try_into()
        .map_err(|_| AppError::Internal("Public key has the wrong length".into()))?;
    Ok(PublicKey::from(arr))
}

/// Seal a 32-byte key to a recipient's public key.
/// Output: ephemeral public key (32) ‖ nonce ‖ ciphertext ‖ tag.
pub fn seal(recipient_public: &[u8], key: &[u8; KEY_LEN]) -> Result<Vec<u8>, AppError> {
    let recipient = public_key_from(recipient_public)?;
    let eph = StaticSecret::random_from_rng(&mut crate::utils::rng::os_rng());
    let eph_pub = PublicKey::from(&eph);
    let shared = eph.diffie_hellman(&recipient);
    if !shared.was_contributory() {
        return Err(AppError::Internal("Recipient public key is invalid".into()));
    }
    let kek = seal_kek(shared.as_bytes(), eph_pub.as_bytes(), recipient.as_bytes());
    let wrapped = aes_gcm_wrap(&kek, key)?;
    let mut out = Vec::with_capacity(SEALED_LEN);
    out.extend_from_slice(eph_pub.as_bytes());
    out.extend_from_slice(&wrapped);
    Ok(out)
}

/// Open a key sealed with [`seal`].
pub fn open(secret: &UserSecret, sealed: &[u8]) -> Result<Zeroizing<[u8; KEY_LEN]>, AppError> {
    if sealed.len() != SEALED_LEN {
        return Err(AppError::Internal("Sealed key has the wrong length".into()));
    }
    let (eph_bytes, wrapped) = sealed.split_at(KEY_LEN);
    let eph_pub = public_key_from(eph_bytes)?;
    let own = StaticSecret::from(*secret.as_bytes());
    let shared = own.diffie_hellman(&eph_pub);
    if !shared.was_contributory() {
        return Err(AppError::Internal("Sealed key is invalid".into()));
    }
    let own_pub = PublicKey::from(&own);
    let kek = seal_kek(shared.as_bytes(), eph_pub.as_bytes(), own_pub.as_bytes());
    Ok(Zeroizing::new(aes_gcm_unwrap(&kek, wrapped)?))
}

/// A fresh salt for [`wrap_with_password`], tagged with the KDF version.
pub fn new_salt() -> Vec<u8> {
    let mut salt = Vec::with_capacity(1 + SALT_RANDOM_LEN);
    salt.push(KDF_V1);
    salt.extend_from_slice(&crate::utils::rng::random_array::<SALT_RANDOM_LEN>());
    salt
}

/// Argon2id(password, salt) → 32-byte key. CPU- and memory-heavy: call from
/// `spawn_blocking` (or use the async helpers below).
pub(crate) fn derive_password_key(
    password: &str,
    salt: &[u8],
) -> Result<Zeroizing<[u8; KEY_LEN]>, AppError> {
    let (version, random) = salt
        .split_first()
        .ok_or_else(|| AppError::Internal("Empty KDF salt".into()))?;
    let (m, t, p) = match *version {
        KDF_V1 => KDF_V1_PARAMS,
        v => return Err(AppError::Internal(format!("Unknown KDF version {v}"))),
    };
    argon2id_key((m, t, p), password, random)
}

fn argon2id_key(
    (m, t, p): (u32, u32, u32),
    password: &str,
    salt: &[u8],
) -> Result<Zeroizing<[u8; KEY_LEN]>, AppError> {
    let params = Params::new(m, t, p, Some(KEY_LEN))
        .map_err(|e| AppError::Internal(format!("Bad KDF params: {e}")))?;
    let mut out = Zeroizing::new([0u8; KEY_LEN]);
    Argon2::new(Algorithm::Argon2id, Version::V0x13, params)
        .hash_password_into(password.as_bytes(), salt, out.as_mut())
        .map_err(|e| AppError::Internal(format!("Key derivation failed: {e}")))?;
    Ok(out)
}

/// Wrap `key` with a key derived from `password` and `salt`.
pub async fn wrap_with_password(
    password: &str,
    salt: &[u8],
    key: &[u8; KEY_LEN],
) -> Result<Vec<u8>, AppError> {
    let password = Zeroizing::new(password.to_owned());
    let salt = salt.to_vec();
    let key = Zeroizing::new(*key);
    tokio::task::spawn_blocking(move || {
        let kek = derive_password_key(&password, &salt)?;
        aes_gcm_wrap(&kek, &key)
    })
    .await
    .map_err(|e| AppError::Internal(format!("Key derivation task failed: {e}")))?
}

/// Unwrap a key made by [`wrap_with_password`]. A wrong password is
/// [`AppError::BadPassphrase`].
pub async fn unwrap_with_password(
    password: &str,
    salt: &[u8],
    wrapped: &[u8],
) -> Result<Zeroizing<[u8; KEY_LEN]>, AppError> {
    if wrapped.len() != WRAPPED_LEN {
        return Err(AppError::Internal(
            "Wrapped key has the wrong length".into(),
        ));
    }
    let password = Zeroizing::new(password.to_owned());
    let salt = salt.to_vec();
    let wrapped = wrapped.to_vec();
    tokio::task::spawn_blocking(move || {
        let kek = derive_password_key(&password, &salt)?;
        aes_gcm_unwrap(&kek, &wrapped)
            .map(Zeroizing::new)
            .map_err(|_| AppError::BadPassphrase)
    })
    .await
    .map_err(|e| AppError::Internal(format!("Key derivation task failed: {e}")))?
}

// ---------------------------------------------------------------------------
// Recovery keys
// ---------------------------------------------------------------------------

/// Random bytes in a recovery key (224 bits). The key is shown to the person
/// once and never stored; see `services::recovery_keys`.
pub const RECOVERY_SECRET_LEN: usize = 28;
/// Format of a recovery wrap: HKDF-SHA256 then AES-256-GCM (as for sealing).
pub const RECOVERY_WRAP_V1: i64 = 1;
const RECOVERY_INFO: &[u8] = b"irondrive/recovery/v1/";
const RECOVERY_SALT_LEN: usize = 16;

/// A fresh salt for [`wrap_with_recovery_key`].
pub fn new_recovery_salt() -> Vec<u8> {
    crate::utils::rng::random_array::<RECOVERY_SALT_LEN>().to_vec()
}

/// AES key for a recovery wrap. The recovery key is random, so HKDF is
/// enough (no password stretching). `context` (`user:<id>` or `space:<id>`)
/// goes into the HKDF info, so a wrap only opens for the account or space it
/// was made for. Both steps exist in WebCrypto, so a browser client can make
/// and open the same wraps.
fn recovery_kek(
    secret: &[u8; RECOVERY_SECRET_LEN],
    salt: &[u8],
    context: &str,
) -> Zeroizing<[u8; KEY_LEN]> {
    let hk = Hkdf::<Sha256>::new(Some(salt), secret);
    let info = [RECOVERY_INFO, context.as_bytes()].concat();
    let mut kek = Zeroizing::new([0u8; KEY_LEN]);
    hk.expand(&info, kek.as_mut())
        .expect("32 bytes is a valid HKDF-SHA256 output length");
    kek
}

/// Wrap `key` under a recovery key, bound to `context`.
pub fn wrap_with_recovery_key(
    secret: &[u8; RECOVERY_SECRET_LEN],
    salt: &[u8],
    context: &str,
    key: &[u8; KEY_LEN],
) -> Result<Vec<u8>, AppError> {
    if salt.len() != RECOVERY_SALT_LEN {
        return Err(AppError::Internal(
            "Recovery salt has the wrong length".into(),
        ));
    }
    aes_gcm_wrap(&recovery_kek(secret, salt, context), key)
}

/// Open a wrap made by [`wrap_with_recovery_key`]. A wrong recovery key, salt
/// or context is [`AppError::BadPassphrase`].
pub fn unwrap_with_recovery_key(
    secret: &[u8; RECOVERY_SECRET_LEN],
    salt: &[u8],
    context: &str,
    wrapped: &[u8],
) -> Result<Zeroizing<[u8; KEY_LEN]>, AppError> {
    if wrapped.len() != WRAPPED_LEN || salt.len() != RECOVERY_SALT_LEN {
        return Err(AppError::Internal(
            "Recovery wrap has the wrong length".into(),
        ));
    }
    aes_gcm_unwrap(&recovery_kek(secret, salt, context), wrapped)
        .map(Zeroizing::new)
        .map_err(|_| AppError::BadPassphrase)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn recovery_wrap_round_trips_and_is_bound_to_its_owner() {
        let secret: [u8; RECOVERY_SECRET_LEN] = crate::utils::rng::random_array();
        let salt = new_recovery_salt();
        let key = random_key();
        let wrapped = wrap_with_recovery_key(&secret, &salt, "user:a", &key).unwrap();
        assert_eq!(wrapped.len(), WRAPPED_LEN);
        assert_eq!(
            *unwrap_with_recovery_key(&secret, &salt, "user:a", &wrapped).unwrap(),
            key
        );

        let other: [u8; RECOVERY_SECRET_LEN] = crate::utils::rng::random_array();
        for (s, salt2, ctx) in [
            (&other, salt.clone(), "user:a"),
            (&secret, new_recovery_salt(), "user:a"),
            (&secret, salt.clone(), "user:b"),
            (&secret, salt.clone(), "space:a"),
        ] {
            assert!(matches!(
                unwrap_with_recovery_key(s, &salt2, ctx, &wrapped),
                Err(AppError::BadPassphrase)
            ));
        }
        let mut tampered = wrapped.clone();
        tampered[20] ^= 1;
        assert!(unwrap_with_recovery_key(&secret, &salt, "user:a", &tampered).is_err());
    }

    fn random_key() -> [u8; KEY_LEN] {
        let k: [u8; KEY_LEN] = crate::utils::rng::random_array();
        k
    }

    #[test]
    fn seal_round_trips_and_is_randomised() {
        let alice = UserSecret::generate();
        let key = random_key();
        let a = seal(&alice.public_key(), &key).unwrap();
        let b = seal(&alice.public_key(), &key).unwrap();
        assert_eq!(a.len(), SEALED_LEN);
        assert_ne!(a, b, "each seal uses a fresh ephemeral key");
        assert_eq!(*open(&alice, &a).unwrap(), key);
        assert_eq!(*open(&alice, &b).unwrap(), key);
    }

    #[test]
    fn sealed_key_cannot_be_opened_by_someone_else() {
        let alice = UserSecret::generate();
        let bob = UserSecret::generate();
        let sealed = seal(&alice.public_key(), &random_key()).unwrap();
        assert!(open(&bob, &sealed).is_err());
    }

    #[test]
    fn tampered_seal_is_rejected() {
        let alice = UserSecret::generate();
        let mut sealed = seal(&alice.public_key(), &random_key()).unwrap();
        for i in [0, 40, SEALED_LEN - 1] {
            sealed[i] ^= 1;
            assert!(open(&alice, &sealed).is_err(), "flip at byte {i}");
            sealed[i] ^= 1;
        }
        assert!(open(&alice, &sealed[1..]).is_err());
    }

    #[test]
    fn low_order_public_key_is_refused() {
        assert!(seal(&[0u8; KEY_LEN], &random_key()).is_err());
    }

    #[tokio::test]
    async fn password_wrap_round_trips() {
        let salt = new_salt();
        let key = random_key();
        let wrapped = wrap_with_password("hunter2 but longer", &salt, &key)
            .await
            .unwrap();
        let back = unwrap_with_password("hunter2 but longer", &salt, &wrapped)
            .await
            .unwrap();
        assert_eq!(*back, key);
    }

    #[tokio::test]
    async fn wrong_password_or_salt_is_bad_passphrase() {
        let salt = new_salt();
        let wrapped = wrap_with_password("right", &salt, &random_key())
            .await
            .unwrap();
        assert!(matches!(
            unwrap_with_password("wrong", &salt, &wrapped).await,
            Err(AppError::BadPassphrase)
        ));
        assert!(matches!(
            unwrap_with_password("right", &new_salt(), &wrapped).await,
            Err(AppError::BadPassphrase)
        ));
    }

    #[test]
    fn new_salt_is_version_byte_then_random_bytes() {
        let a = new_salt();
        let b = new_salt();
        assert_eq!(a.len(), 1 + 16);
        assert_eq!(a[0], KDF_V1);
        assert_eq!(b[0], 1);
        assert_ne!(a[1..], b[1..]);
    }

    #[test]
    fn unknown_kdf_version_is_an_error() {
        let mut salt = new_salt();
        salt[0] = 99;
        assert!(derive_password_key("x", &salt).is_err());
    }

    // Known-answer tests. The expected values were produced by the previous
    // crate versions (argon2 0.5, hkdf 0.12, x25519-dalek 2, aes-gcm 0.10);
    // keys sealed or wrapped before an upgrade must still open after it.

    fn unhex<const N: usize>(s: &str) -> [u8; N] {
        hex::decode(s).unwrap().try_into().unwrap()
    }

    #[test]
    fn kat_argon2id_production_params() {
        let salt: Vec<u8> = (0u8..16).collect();
        let key = argon2id_key((64 * 1024, 3, 1), "space password", &salt).unwrap();
        assert_eq!(
            hex::encode(*key),
            "948962f9a91ae801b7e0bc48bb15a585e17d8b76ae02357e6bf11482c1f58c65"
        );
    }

    #[test]
    fn kat_x25519_public_key() {
        let alice = UserSecret::from_bytes([0x11; KEY_LEN]);
        assert_eq!(
            hex::encode(alice.public_key()),
            "7b4e909bbe7ffe44c465a220037d608ee35897d31ef972f07f74892cb0f73f13"
        );
    }

    #[test]
    fn kat_open_previously_sealed_key() {
        let alice = UserSecret::from_bytes([0x11; KEY_LEN]);
        let sealed: [u8; SEALED_LEN] = unhex(
            "0faa684ed28867b97f4a6a2dee5df8ce974e76b7018e3f22a1c4cf2678570f20\
             444444444444444444444444\
             6f79fdb368a69598ee46e8f041166e17aa4408b7d65e84a593fcfe73d2e651ae\
             a9f38750c0e16b8c7d40d9cfefc9e1f0",
        );
        assert_eq!(*open(&alice, &sealed).unwrap(), [0x33; KEY_LEN]);
    }

    #[tokio::test]
    async fn kat_unwrap_previously_password_wrapped_key() {
        let salt = hex::decode("01000102030405060708090a0b0c0d0e0f").unwrap();
        let wrapped: [u8; WRAPPED_LEN] = unhex(
            "555555555555555555555555\
             4331d4de058281ff7f715e99d1062320a7cc2eeab22a4a15ae91f0cd83d765c2\
             03baeeab5c12a126a3c5239044b18581",
        );
        let key = unwrap_with_password("space password", &salt, &wrapped)
            .await
            .unwrap();
        assert_eq!(*key, [0x33; KEY_LEN]);
    }
}
