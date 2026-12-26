//! Public-key seals, version 2 (§3.2, §4.7).
//!
//! ```text
//! seal = 02 ‖ kem_id (2) ‖ kdf_id (2) ‖ aead_id (2) ‖ enc (1120) ‖ ciphertext (n + 16)
//! ```
//!
//! HPKE base mode (RFC 9180) single-shot `Seal(pk_R, info, aad = "", pt)`
//! with the X-Wing KEM (`MLKEM768-X25519`, `0x647a`), HKDF-SHA256 (`0x0001`)
//! and AES-256-GCM (`0x0002`). Only these IDs are accepted: there's no
//! classic-only mode.
//!
//! X-Wing private keys are 32-byte seeds, used as they are (not through
//! HPKE's `DeriveKeyPair`). Decapsulation is the plain X-Wing one, which
//! accepts an all-zero X25519 result, so the bytes match the specification
//! and other implementations.
//!
//! With the `verify` feature alone, only the public parts are here: public
//! keys, [`SealParts`] and seal signature checks.

use alloc::vec::Vec;

#[cfg(feature = "client")]
use hpke::aead::AesGcm256;
#[cfg(feature = "client")]
use hpke::kdf::HkdfSha256;
use hpke::kem::XWing;
use hpke::{Deserializable, Serializable};
#[cfg(feature = "client")]
use hpke::{Kem as _, OpModeR, OpModeS};
#[cfg(feature = "client")]
use zeroize::Zeroizing;

use crate::encode::{labels, Encoder};
#[cfg(feature = "client")]
use crate::keys::Key;
#[cfg(feature = "client")]
use crate::rng::{self, FixedRng};
use crate::sign::VerifyingKey;
#[cfg(feature = "client")]
use crate::sign::{SigningKey, SIGNATURE_LEN};
use crate::{Error, Result};

#[cfg(feature = "client")]
type XWingPrivateKey = <XWing as hpke::Kem>::PrivateKey;
type XWingPublicKey = <XWing as hpke::Kem>::PublicKey;
#[cfg(feature = "client")]
type XWingEncappedKey = <XWing as hpke::Kem>::EncappedKey;

/// Leading byte of a seal.
pub const SEAL_VERSION: u8 = 2;
/// HPKE KEM ID of X-Wing.
pub const KEM_XWING: u16 = 0x647a;
/// HPKE KDF ID of HKDF-SHA256.
pub const KDF_HKDF_SHA256: u16 = 0x0001;
/// HPKE AEAD ID of AES-256-GCM.
pub const AEAD_AES_256_GCM: u16 = 0x0002;
/// Length of an X-Wing public key: ML-KEM-768 (1184) ‖ X25519 (32).
pub const KEM_PUBLIC_KEY_LEN: usize = 1216;
/// Length of an X-Wing encapsulation: ML-KEM-768 (1088) ‖ X25519 (32).
pub const ENC_LEN: usize = 1120;
/// Bytes of randomness one X-Wing encapsulation uses.
pub const ENCAP_RANDOMNESS_LEN: usize = 64;
/// Length of the version and algorithm IDs at the start of a seal.
pub const SEAL_PREFIX_LEN: usize = 7;
/// Length of a seal minus the plaintext length.
pub const SEAL_OVERHEAD: usize = SEAL_PREFIX_LEN + ENC_LEN + 16;
/// Length of a seal of a 32-byte key.
pub const KEY_SEAL_LEN: usize = SEAL_OVERHEAD + 32;
/// Longest `info` accepted. Registry infos are under 100 bytes.
pub const MAX_INFO_LEN: usize = 1024;

/// An X-Wing private key, kept as its 32-byte seed. Wiped when dropped.
#[cfg(feature = "client")]
pub struct KemSecretKey {
    seed: Key,
    sk: XWingPrivateKey,
    public: KemPublicKey,
}

#[cfg(feature = "client")]
impl KemSecretKey {
    /// The key pair for a seed.
    pub fn from_seed(seed: Key) -> Result<Self> {
        let sk = XWingPrivateKey::from_bytes(seed.as_bytes()).map_err(|_| Error::InvalidKey)?;
        let public = KemPublicKey(XWing::sk_to_pk(&sk));
        Ok(KemSecretKey { seed, sk, public })
    }

    /// A new random key pair.
    pub fn generate() -> Result<Self> {
        Self::from_seed(Key::generate()?)
    }

    /// The seed, for storing the key wrapped or sealed.
    pub fn seed(&self) -> &Key {
        &self.seed
    }

    /// The public key.
    pub fn public_key(&self) -> &KemPublicKey {
        &self.public
    }
}

/// An X-Wing public key.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct KemPublicKey(XWingPublicKey);

impl KemPublicKey {
    /// A public key from its KEM ID and 1216 bytes. Any KEM other than
    /// X-Wing is [`Error::UnsupportedKem`].
    pub fn from_bytes(kem_id: u16, bytes: &[u8]) -> Result<Self> {
        if kem_id != KEM_XWING {
            return Err(Error::UnsupportedKem);
        }
        if bytes.len() != KEM_PUBLIC_KEY_LEN {
            return Err(Error::InvalidKey);
        }
        XWingPublicKey::from_bytes(bytes)
            .map(KemPublicKey)
            .map_err(|_| Error::InvalidKey)
    }

    /// The KEM ID.
    pub fn kem_id(&self) -> u16 {
        KEM_XWING
    }

    /// The 1216 key bytes.
    pub fn to_bytes(&self) -> Vec<u8> {
        self.0.to_bytes().to_vec()
    }
}

/// The parts of a seal, after its version and algorithm IDs are checked.
/// The server can use this to refuse unknown formats without any key.
#[derive(Clone, Copy, Debug)]
pub struct SealParts<'a> {
    /// The X-Wing encapsulation.
    pub enc: &'a [u8],
    /// The AEAD ciphertext and tag.
    pub ciphertext: &'a [u8],
}

impl<'a> SealParts<'a> {
    /// Check the leading bytes and the length of a seal.
    pub fn parse(seal: &'a [u8]) -> Result<Self> {
        match seal.first() {
            None => return Err(Error::Malformed),
            Some(&SEAL_VERSION) => {}
            Some(_) => return Err(Error::UnsupportedFormat),
        }
        if seal.len() < SEAL_PREFIX_LEN {
            return Err(Error::Malformed);
        }
        let kem = u16::from_be_bytes([seal[1], seal[2]]);
        let kdf = u16::from_be_bytes([seal[3], seal[4]]);
        let aead = u16::from_be_bytes([seal[5], seal[6]]);
        if kem != KEM_XWING {
            return Err(Error::UnsupportedKem);
        }
        if kdf != KDF_HKDF_SHA256 || aead != AEAD_AES_256_GCM {
            return Err(Error::UnsupportedFormat);
        }
        if seal.len() < SEAL_OVERHEAD {
            return Err(Error::Malformed);
        }
        let (enc, ciphertext) = seal[SEAL_PREFIX_LEN..].split_at(ENC_LEN);
        Ok(SealParts { enc, ciphertext })
    }
}

/// Seal `plaintext` to `recipient`, bound to `info` (§4.8).
#[cfg(feature = "client")]
pub fn seal(recipient: &KemPublicKey, info: &[u8], plaintext: &[u8]) -> Result<Vec<u8>> {
    let mut randomness = Zeroizing::new([0u8; ENCAP_RANDOMNESS_LEN]);
    rng::fill(randomness.as_mut())?;
    seal_with(recipient, info, plaintext, &randomness)
}

/// [`seal`] with fixed encapsulation randomness, for test vectors.
#[cfg(all(feature = "client", any(test, feature = "hazmat")))]
pub fn seal_derand(
    recipient: &KemPublicKey,
    info: &[u8],
    plaintext: &[u8],
    randomness: &[u8; ENCAP_RANDOMNESS_LEN],
) -> Result<Vec<u8>> {
    seal_with(recipient, info, plaintext, randomness)
}

#[cfg(feature = "client")]
fn seal_with(
    recipient: &KemPublicKey,
    info: &[u8],
    plaintext: &[u8],
    randomness: &[u8; ENCAP_RANDOMNESS_LEN],
) -> Result<Vec<u8>> {
    if info.len() > MAX_INFO_LEN {
        return Err(Error::Malformed);
    }
    let mut rng = FixedRng::new(randomness);
    let (enc, ciphertext) = hpke::single_shot_seal_with_rng::<AesGcm256, HkdfSha256, XWing>(
        &OpModeS::Base,
        &recipient.0,
        info,
        plaintext,
        b"",
        &mut rng,
    )
    .map_err(|_| Error::InvalidKey)?;
    rng.finish()?;
    let mut out = Vec::with_capacity(SEAL_OVERHEAD + plaintext.len());
    out.push(SEAL_VERSION);
    out.extend_from_slice(&KEM_XWING.to_be_bytes());
    out.extend_from_slice(&KDF_HKDF_SHA256.to_be_bytes());
    out.extend_from_slice(&AEAD_AES_256_GCM.to_be_bytes());
    out.extend_from_slice(&enc.to_bytes());
    out.extend_from_slice(&ciphertext);
    Ok(out)
}

/// Open a seal. A wrong key, a changed seal or a different `info` (another
/// recipient, slot or epoch) all give [`Error::Decrypt`].
#[cfg(feature = "client")]
pub fn open(recipient: &KemSecretKey, info: &[u8], seal: &[u8]) -> Result<Zeroizing<Vec<u8>>> {
    if info.len() > MAX_INFO_LEN {
        return Err(Error::Malformed);
    }
    let parts = SealParts::parse(seal)?;
    let enc = XWingEncappedKey::from_bytes(parts.enc).map_err(|_| Error::Malformed)?;
    hpke::single_shot_open::<AesGcm256, HkdfSha256, XWing>(
        &OpModeR::Base,
        &recipient.sk,
        &enc,
        info,
        parts.ciphertext,
        b"",
    )
    .map(Zeroizing::new)
    .map_err(|_| Error::Decrypt)
}

/// Plain X-Wing encapsulation with fixed randomness, for the upstream X-Wing
/// vectors. Returns the shared secret and the 1120-byte encapsulation.
#[cfg(all(feature = "client", any(test, feature = "hazmat")))]
pub fn xwing_encapsulate_derand(
    recipient: &KemPublicKey,
    randomness: &[u8; ENCAP_RANDOMNESS_LEN],
) -> Result<([u8; 32], Vec<u8>)> {
    let mut rng = FixedRng::new(randomness);
    let (ss, enc) =
        XWing::encap_with_rng(&recipient.0, None, &mut rng).map_err(|_| Error::InvalidKey)?;
    rng.finish()?;
    let mut out = [0u8; 32];
    out.copy_from_slice(&ss.0);
    Ok((out, enc.to_bytes().to_vec()))
}

/// Plain X-Wing decapsulation, for the upstream X-Wing vectors.
#[cfg(all(feature = "client", any(test, feature = "hazmat")))]
pub fn xwing_decapsulate(recipient: &KemSecretKey, enc: &[u8]) -> Result<[u8; 32]> {
    let enc = XWingEncappedKey::from_bytes(enc).map_err(|_| Error::Malformed)?;
    let ss = XWing::decap(&recipient.sk, None, &enc).map_err(|_| Error::Decrypt)?;
    let mut out = [0u8; 32];
    out.copy_from_slice(&ss.0);
    Ok(out)
}

/// Seal a 32-byte key. The result is [`KEY_SEAL_LEN`] (1175) bytes.
#[cfg(feature = "client")]
pub fn seal_key(recipient: &KemPublicKey, info: &[u8], key: &Key) -> Result<Vec<u8>> {
    seal(recipient, info, key.as_bytes())
}

/// [`seal_key`] with fixed encapsulation randomness, for test vectors.
#[cfg(all(feature = "client", any(test, feature = "hazmat")))]
pub fn seal_key_derand(
    recipient: &KemPublicKey,
    info: &[u8],
    key: &Key,
    randomness: &[u8; ENCAP_RANDOMNESS_LEN],
) -> Result<Vec<u8>> {
    seal_with(recipient, info, key.as_bytes(), randomness)
}

/// Open a seal of a 32-byte key.
#[cfg(feature = "client")]
pub fn open_key(recipient: &KemSecretKey, info: &[u8], seal: &[u8]) -> Result<Key> {
    if seal.len() != KEY_SEAL_LEN {
        // Check the format first, so unknown versions and KEMs say so.
        SealParts::parse(seal)?;
        return Err(Error::Malformed);
    }
    let plain = open(recipient, info, seal)?;
    Key::from_slice(&plain)
}

/// What a sealer signs: `"irondrive/v1/seal-sig" ‖ info ‖ seal`, with both
/// fields length-prefixed (§4.7, §4.9).
pub fn seal_signature_message(info: &[u8], seal: &[u8]) -> Result<Vec<u8>> {
    Ok(Encoder::new(labels::SEAL_SIG)
        .var(info)?
        .var(seal)?
        .finish())
}

/// Sign a seal (envelopes, group keys, link seals).
#[cfg(feature = "client")]
pub fn sign_seal(signer: &SigningKey, info: &[u8], seal: &[u8]) -> Result<[u8; SIGNATURE_LEN]> {
    Ok(signer.sign(&seal_signature_message(info, seal)?))
}

/// Check a seal's signature. Recipients ignore seals that aren't signed by
/// someone they trust (§4.7, §8).
pub fn verify_seal(
    sealer: &VerifyingKey,
    info: &[u8],
    seal: &[u8],
    signature: &[u8],
) -> Result<()> {
    sealer.verify(&seal_signature_message(info, seal)?, signature)
}

#[cfg(all(test, feature = "client"))]
mod tests {
    use super::*;

    fn recipient() -> KemSecretKey {
        KemSecretKey::from_seed(Key::from_bytes([42; 32])).unwrap()
    }

    #[test]
    fn seals_round_trip_and_have_the_documented_size() {
        let sk = recipient();
        let key = Key::from_bytes([7; 32]);
        let s = seal_key(sk.public_key(), b"info", &key).unwrap();
        assert_eq!(s.len(), KEY_SEAL_LEN);
        assert_eq!(KEY_SEAL_LEN, 1175);
        assert_eq!(&s[..7], &[2, 0x64, 0x7a, 0, 1, 0, 2]);
        assert_eq!(open_key(&sk, b"info", &s).unwrap(), key);
        let long = seal(sk.public_key(), b"", &[1; 3000]).unwrap();
        assert_eq!(&open(&sk, b"", &long).unwrap()[..], &[1; 3000][..]);
    }

    #[test]
    fn seals_are_bound_to_info_and_key() {
        let sk = recipient();
        let s =
            seal_key_derand(sk.public_key(), b"a", &Key::from_bytes([7; 32]), &[9; 64]).unwrap();
        assert_eq!(open_key(&sk, b"b", &s), Err(Error::Decrypt));
        let other = KemSecretKey::from_seed(Key::from_bytes([43; 32])).unwrap();
        assert_eq!(open_key(&other, b"a", &s), Err(Error::Decrypt));
        let mut bad = s.clone();
        let last = bad.len() - 1;
        bad[last] ^= 1;
        assert_eq!(open_key(&sk, b"a", &bad), Err(Error::Decrypt));
        let mut bad = s.clone();
        bad[100] ^= 1; // inside the ML-KEM ciphertext: implicit rejection
        assert_eq!(open_key(&sk, b"a", &bad), Err(Error::Decrypt));
    }

    #[test]
    fn fixed_randomness_is_deterministic() {
        let sk = recipient();
        let a = seal_derand(sk.public_key(), b"i", b"pt", &[1; 64]).unwrap();
        let b = seal_derand(sk.public_key(), b"i", b"pt", &[1; 64]).unwrap();
        let c = seal_derand(sk.public_key(), b"i", b"pt", &[2; 64]).unwrap();
        assert_eq!(a, b);
        assert_ne!(a, c);
    }

    #[test]
    fn unknown_formats_are_refused() {
        let sk = recipient();
        let s = seal_key(sk.public_key(), b"", &Key::from_bytes([7; 32])).unwrap();
        let mut v = s.clone();
        v[0] = 1;
        assert_eq!(open_key(&sk, b"", &v), Err(Error::UnsupportedFormat));
        let mut k = s.clone();
        k[2] = 0x41; // 0x6441
        assert_eq!(open_key(&sk, b"", &k), Err(Error::UnsupportedKem));
        let mut k = s.clone();
        k[1] = 0;
        k[2] = 0x20; // DHKEM(X25519)
        assert_eq!(open(&sk, b"", &k), Err(Error::UnsupportedKem));
        let mut d = s.clone();
        d[4] = 2;
        assert_eq!(open(&sk, b"", &d), Err(Error::UnsupportedFormat));
        let mut a = s.clone();
        a[6] = 3;
        assert_eq!(open(&sk, b"", &a), Err(Error::UnsupportedFormat));
        assert_eq!(
            open(&sk, b"", &s[..SEAL_OVERHEAD - 1]),
            Err(Error::Malformed)
        );
        assert_eq!(open(&sk, b"", &[]), Err(Error::Malformed));
        assert_eq!(open_key(&sk, b"", &s[..s.len() - 1]), Err(Error::Malformed));
        assert!(matches!(
            KemPublicKey::from_bytes(0x0020, &sk.public_key().to_bytes()),
            Err(Error::UnsupportedKem)
        ));
        assert!(matches!(
            KemPublicKey::from_bytes(KEM_XWING, &[0; 100]),
            Err(Error::InvalidKey)
        ));
    }

    #[test]
    fn seal_signatures() {
        let signer = SigningKey::from_seed(&Key::from_bytes([3; 32]));
        let sk = recipient();
        let s = seal_key(sk.public_key(), b"info", &Key::from_bytes([7; 32])).unwrap();
        let sig = sign_seal(&signer, b"info", &s).unwrap();
        let public = signer.verifying_key();
        verify_seal(&public, b"info", &s, &sig).unwrap();
        assert_eq!(
            verify_seal(&public, b"infp", &s, &sig),
            Err(Error::BadSignature)
        );
        let other = SigningKey::from_seed(&Key::from_bytes([4; 32])).verifying_key();
        assert_eq!(
            verify_seal(&other, b"info", &s, &sig),
            Err(Error::BadSignature)
        );
        let msg = seal_signature_message(b"ab", b"c").unwrap();
        let mut want = labels::SEAL_SIG.as_bytes().to_vec();
        want.extend_from_slice(&[0, 0, 0, 2, b'a', b'b', 0, 0, 0, 1, b'c']);
        assert_eq!(msg, want);
    }
}
