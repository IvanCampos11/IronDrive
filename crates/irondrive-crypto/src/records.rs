//! Seal `info` strings (§4.8) and signed records (§4.9).
//!
//! One encoder per record, so the browser and the desktop app produce
//! identical bytes. Records that later slices define (epoch records, grants,
//! recovery requests) get their encoders with those slices.

use alloc::string::String;
use alloc::vec::Vec;

use crate::encode::{labels, Encoder, Id};
use crate::seal::KemPublicKey;
use crate::sign::VerifyingKey;
use crate::Result;

/// Who a space envelope or a space owner is.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(u8)]
pub enum Principal {
    /// A user account.
    Account = 1,
    /// A group.
    Group = 2,
}

/// The public keys of an account, device, group or recovery key: an Ed25519
/// key and an X-Wing key. Encoded as `sig_alg ‖ sig_pub ‖ kem_id ‖ kem_pub`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PublicKeys {
    /// The signing key.
    pub sig: VerifyingKey,
    /// The KEM key.
    pub kem: KemPublicKey,
}

impl PublicKeys {
    /// Public keys from their algorithm IDs and bytes, as stored. Unknown
    /// algorithms, wrong lengths and unusable keys are refused.
    pub fn from_parts(sig_alg: u8, sig_pub: &[u8], kem_id: u16, kem_pub: &[u8]) -> Result<Self> {
        Ok(PublicKeys {
            sig: VerifyingKey::from_bytes(sig_alg, sig_pub)?,
            kem: KemPublicKey::from_bytes(kem_id, kem_pub)?,
        })
    }

    /// Append `sig_alg ‖ sig_pub ‖ kem_id ‖ kem_pub` to an encoder.
    pub fn encode_into(&self, enc: Encoder) -> Encoder {
        enc.u8(self.sig.sig_alg())
            .fixed(&self.sig.to_bytes())
            .u16(self.kem.kem_id())
            .fixed(&self.kem.to_bytes())
    }

    /// The bytes alone (1251 for Ed25519 and X-Wing). The pairing hashes use
    /// these (§11.2).
    pub fn to_bytes(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(1251);
        out.push(self.sig.sig_alg());
        out.extend_from_slice(&self.sig.to_bytes());
        out.extend_from_slice(&self.kem.kem_id().to_be_bytes());
        out.extend_from_slice(&self.kem.to_bytes());
        out
    }
}

// --- Seal info strings (§4.8) ---

/// `"irondrive/v1/envelope" ‖ space_id ‖ epoch ‖ recipient_type ‖
/// recipient_id ‖ recipient_key_version`.
pub fn envelope_info(
    space_id: &Id,
    epoch: u64,
    recipient_type: Principal,
    recipient_id: &Id,
    recipient_key_version: u32,
) -> Vec<u8> {
    Encoder::new(labels::ENVELOPE)
        .id(space_id)
        .u64(epoch)
        .u8(recipient_type as u8)
        .id(recipient_id)
        .u32(recipient_key_version)
        .finish()
}

/// `"irondrive/v1/group-key" ‖ group_id ‖ group_epoch ‖ user_id ‖ key_version`.
pub fn group_key_info(group_id: &Id, group_epoch: u64, user_id: &Id, key_version: u32) -> Vec<u8> {
    Encoder::new(labels::GROUP_KEY)
        .id(group_id)
        .u64(group_epoch)
        .id(user_id)
        .u32(key_version)
        .finish()
}

/// `"irondrive/v1/slot/device" ‖ user_id ‖ device_id ‖ ark_version`.
pub fn device_slot_info(user_id: &Id, device_id: &Id, ark_version: u32) -> Vec<u8> {
    Encoder::new(labels::SLOT_DEVICE)
        .id(user_id)
        .id(device_id)
        .u32(ark_version)
        .finish()
}

/// `"irondrive/v1/slot/recovery" ‖ user_id ‖ recovery_id ‖ ark_version`.
pub fn recovery_slot_info(user_id: &Id, recovery_id: &Id, ark_version: u32) -> Vec<u8> {
    Encoder::new(labels::SLOT_RECOVERY)
        .id(user_id)
        .id(recovery_id)
        .u32(ark_version)
        .finish()
}

/// `"irondrive/v1/slot/contact" ‖ user_id ‖ contact_id ‖ contact_key_version ‖
/// ark_version`.
pub fn contact_slot_info(
    user_id: &Id,
    contact_id: &Id,
    contact_key_version: u32,
    ark_version: u32,
) -> Vec<u8> {
    Encoder::new(labels::SLOT_CONTACT)
        .id(user_id)
        .id(contact_id)
        .u32(contact_key_version)
        .u32(ark_version)
        .finish()
}

/// `"irondrive/v1/slot/org" ‖ user_id ‖ escrow_key_id ‖ ark_version`.
pub fn org_slot_info(user_id: &Id, escrow_key_id: &Id, ark_version: u32) -> Vec<u8> {
    Encoder::new(labels::SLOT_ORG)
        .id(user_id)
        .id(escrow_key_id)
        .u32(ark_version)
        .finish()
}

/// `"irondrive/v1/link" ‖ link_id ‖ node_id ‖ node_key_version`.
pub fn link_info(link_id: &Id, node_id: &Id, node_key_version: u32) -> Vec<u8> {
    Encoder::new(labels::LINK)
        .id(link_id)
        .id(node_id)
        .u32(node_key_version)
        .finish()
}

// --- Signed records ---

/// An account's public key bundle (§4.2), signed with its own Ed25519 key.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PublicBundle {
    /// The account.
    pub user_id: Id,
    /// Starts at 1 and goes up with each new bundle.
    pub key_version: u32,
    /// The account's keys.
    pub keys: PublicKeys,
    /// Unix seconds.
    pub created_at: u64,
}

impl PublicBundle {
    /// `"irondrive/v1/bundle" ‖ user_id ‖ key_version ‖ sig_alg ‖ sig_pub ‖
    /// kem_id ‖ kem_pub ‖ created_at`.
    pub fn encode(&self) -> Vec<u8> {
        let enc = Encoder::new(labels::BUNDLE)
            .id(&self.user_id)
            .u32(self.key_version);
        self.keys.encode_into(enc).u64(self.created_at).finish()
    }

    /// Check the bundle's signature by its own signing key.
    pub fn verify(&self, signature: &[u8]) -> Result<()> {
        self.keys.sig.verify(&self.encode(), signature)
    }
}

/// Check a continuity signature (§4.2): the previous bundle's signing key
/// signed [`key_continuity`] for the new bundle.
pub fn verify_key_continuity(
    previous: &VerifyingKey,
    old_key_version: u32,
    new_bundle: &PublicBundle,
    signature: &[u8],
) -> Result<()> {
    previous.verify(
        &key_continuity(&new_bundle.user_id, old_key_version, new_bundle)?,
        signature,
    )
}

/// What the previous signing key signs when an account gets a new bundle
/// (§4.2): `"irondrive/v1/key-continuity" ‖ user_id ‖ old_key_version ‖
/// new bundle (length-prefixed)`.
pub fn key_continuity(
    user_id: &Id,
    old_key_version: u32,
    new_bundle: &PublicBundle,
) -> Result<Vec<u8>> {
    Ok(Encoder::new(labels::KEY_CONTINUITY)
        .id(user_id)
        .u32(old_key_version)
        .var(&new_bundle.encode())?
        .finish())
}

/// A device certificate (§11.2), signed by the account key.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DeviceCertificate {
    /// The account.
    pub user_id: Id,
    /// The device.
    pub device_id: Id,
    /// The device's keys.
    pub keys: PublicKeys,
    /// The name shown in the device list, e.g. "Desktop on Linux".
    pub name: String,
    /// Unix seconds.
    pub created_at: u64,
}

impl DeviceCertificate {
    /// `"irondrive/v1/device-cert" ‖ user_id ‖ device_id ‖ sig_alg ‖ sig_pub ‖
    /// kem_id ‖ kem_pub ‖ name (length-prefixed UTF-8) ‖ created_at`.
    pub fn encode(&self) -> Result<Vec<u8>> {
        let enc = Encoder::new(labels::DEVICE_CERT)
            .id(&self.user_id)
            .id(&self.device_id);
        Ok(self
            .keys
            .encode_into(enc)
            .var(self.name.as_bytes())?
            .u64(self.created_at)
            .finish())
    }

    /// Check the certificate's signature by the account key.
    pub fn verify(&self, account: &VerifyingKey, signature: &[u8]) -> Result<()> {
        account.verify(&self.encode()?, signature)
    }
}

/// The genesis record of an E2EE space (§8.1), signed by its creator.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Genesis {
    /// The space.
    pub space_id: Id,
    /// Whether a user or a group owns it.
    pub owner_type: Principal,
    /// The owner.
    pub owner_id: Id,
    /// The account that created it and signs this record.
    pub creator_id: Id,
    /// The key version of the creator's bundle.
    pub creator_key_version: u32,
    /// Unix seconds.
    pub created_at: u64,
}

impl Genesis {
    /// `"irondrive/v1/genesis" ‖ space_id ‖ owner_type ‖ owner_id ‖ creator_id ‖
    /// creator_key_version ‖ created_at`.
    pub fn encode(&self) -> Vec<u8> {
        Encoder::new(labels::GENESIS)
            .id(&self.space_id)
            .u8(self.owner_type as u8)
            .id(&self.owner_id)
            .id(&self.creator_id)
            .u32(self.creator_key_version)
            .u64(self.created_at)
            .finish()
    }
}

/// Authorship of a file version (§7.6), signed by its author's account key.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct VersionRecord {
    /// The entry.
    pub entry_id: Id,
    /// This version.
    pub version_id: Id,
    /// The version this one follows, if any.
    pub previous_version_id: Option<Id>,
    /// SHA-256 of the whole blob.
    pub ciphertext_sha256: [u8; 32],
    /// SHA-256 of `enc_meta`.
    pub meta_sha256: [u8; 32],
    /// The device that wrote it.
    pub device_id: Id,
    /// For a copy or restore that reuses another version's blob (§7.3).
    pub source_version_id: Option<Id>,
}

impl VersionRecord {
    /// `"irondrive/v1/version" ‖ entry_id ‖ version_id ‖ previous_version_id ‖
    /// ciphertext_sha256 ‖ meta_sha256 ‖ device_id ‖ source_version_id`. An
    /// absent ID is 16 zero bytes.
    pub fn encode(&self) -> Vec<u8> {
        Encoder::new(labels::VERSION)
            .id(&self.entry_id)
            .id(&self.version_id)
            .opt_id(self.previous_version_id.as_ref())
            .fixed(&self.ciphertext_sha256)
            .fixed(&self.meta_sha256)
            .id(&self.device_id)
            .opt_id(self.source_version_id.as_ref())
            .finish()
    }
}

/// Authorship of a thumbnail or preview (§16.1), signed by its maker.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct RenditionRecord {
    /// The version it belongs to.
    pub version_id: Id,
    /// The rendition.
    pub rendition_id: Id,
    /// SHA-256 of the rendition blob.
    pub blob_sha256: [u8; 32],
}

impl RenditionRecord {
    /// `"irondrive/v1/rendition" ‖ version_id ‖ rendition_id ‖ blob_sha256`.
    pub fn encode(&self) -> Vec<u8> {
        Encoder::new(labels::RENDITION)
            .id(&self.version_id)
            .id(&self.rendition_id)
            .fixed(&self.blob_sha256)
            .finish()
    }
}

/// A trusted-contact record (§11.4), signed by the user's account key.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ContactRecord {
    /// The user who can be recovered.
    pub user_id: Id,
    /// The contact.
    pub contact_id: Id,
    /// The key version of the contact's bundle that the slot is sealed to.
    pub contact_key_version: u32,
    /// The waiting period, 7 to 30 days. The server enforces the range.
    pub wait_days: u32,
    /// Unix seconds.
    pub created_at: u64,
}

impl ContactRecord {
    /// `"irondrive/v1/contact" ‖ user_id ‖ contact_id ‖ contact_key_version ‖
    /// wait_days ‖ created_at`.
    pub fn encode(&self) -> Vec<u8> {
        Encoder::new(labels::CONTACT)
            .id(&self.user_id)
            .id(&self.contact_id)
            .u32(self.contact_key_version)
            .u32(self.wait_days)
            .u64(self.created_at)
            .finish()
    }
}

/// A contact accepting (§11.4), signed by the contact's account key.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ContactAcceptance {
    /// The user who can be recovered.
    pub user_id: Id,
    /// The contact.
    pub contact_id: Id,
    /// Unix seconds.
    pub accepted_at: u64,
}

impl ContactAcceptance {
    /// `"irondrive/v1/accept-contact" ‖ user_id ‖ contact_id ‖ accepted_at`.
    pub fn encode(&self) -> Vec<u8> {
        Encoder::new(labels::ACCEPT_CONTACT)
            .id(&self.user_id)
            .id(&self.contact_id)
            .u64(self.accepted_at)
            .finish()
    }
}

/// What the recovery key's Ed25519 key signs when recovering (§11.1), so it
/// never signs bytes chosen by the server on their own.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct RecoveryChallenge {
    /// The account being recovered.
    pub user_id: Id,
    /// The recovery key row.
    pub recovery_id: Id,
    /// 32 random bytes from the server, used once.
    pub challenge: [u8; 32],
}

impl RecoveryChallenge {
    /// `"irondrive/v1/recovery-challenge" ‖ user_id ‖ recovery_id ‖ challenge`.
    pub fn encode(&self) -> Vec<u8> {
        Encoder::new(labels::RECOVERY_CHALLENGE)
            .id(&self.user_id)
            .id(&self.recovery_id)
            .fixed(&self.challenge)
            .finish()
    }

    /// Check the recovery key's signature over this record. The server runs
    /// this against the stored `signing_public_key`.
    pub fn verify(&self, signing_public_key: &VerifyingKey, signature: &[u8]) -> Result<()> {
        signing_public_key.verify(&self.encode(), signature)
    }
}

#[cfg(all(test, feature = "client"))]
pub(crate) mod tests {
    use super::*;
    use crate::keys::Key;
    use crate::seal::KemSecretKey;
    use crate::sign::SigningKey;

    pub(crate) fn sample_keys() -> PublicKeys {
        PublicKeys {
            sig: SigningKey::from_seed(&Key::from_bytes([1; 32])).verifying_key(),
            kem: KemSecretKey::from_seed(Key::from_bytes([2; 32]))
                .unwrap()
                .public_key()
                .clone(),
        }
    }

    #[test]
    fn info_lengths() {
        let a = Id::from_bytes([1; 16]);
        let b = Id::from_bytes([2; 16]);
        let label = |l: &str| l.len();
        assert_eq!(
            envelope_info(&a, 1, Principal::Group, &b, 3).len(),
            label(labels::ENVELOPE) + 16 + 8 + 1 + 16 + 4
        );
        assert_eq!(
            group_key_info(&a, 1, &b, 3).len(),
            label(labels::GROUP_KEY) + 44
        );
        assert_eq!(
            device_slot_info(&a, &b, 1).len(),
            label(labels::SLOT_DEVICE) + 36
        );
        assert_eq!(
            recovery_slot_info(&a, &b, 1).len(),
            label(labels::SLOT_RECOVERY) + 36
        );
        assert_eq!(
            contact_slot_info(&a, &b, 2, 1).len(),
            label(labels::SLOT_CONTACT) + 40
        );
        assert_eq!(org_slot_info(&a, &b, 1).len(), label(labels::SLOT_ORG) + 36);
        assert_eq!(link_info(&a, &b, 1).len(), label(labels::LINK) + 36);
        // Different recipients give different infos.
        assert_ne!(device_slot_info(&a, &b, 1), device_slot_info(&b, &a, 1));
    }

    #[test]
    fn bundle_and_certificate_layout() {
        let keys = sample_keys();
        assert_eq!(keys.to_bytes().len(), 1251);
        let bundle = PublicBundle {
            user_id: Id::from_bytes([3; 16]),
            key_version: 1,
            keys: keys.clone(),
            created_at: 1_700_000_000,
        };
        let bytes = bundle.encode();
        let start = labels::BUNDLE.len();
        assert_eq!(bytes.len(), start + 16 + 4 + 1251 + 8);
        assert_eq!(&bytes[start + 20..start + 20 + 1251], &keys.to_bytes()[..]);
        let cont = key_continuity(&bundle.user_id, 1, &bundle).unwrap();
        assert_eq!(
            cont.len(),
            labels::KEY_CONTINUITY.len() + 16 + 4 + 4 + bytes.len()
        );
        let cert = DeviceCertificate {
            user_id: bundle.user_id,
            device_id: Id::from_bytes([4; 16]),
            keys,
            name: "Desktop on Linux".into(),
            created_at: 1,
        };
        assert_eq!(
            cert.encode().unwrap().len(),
            labels::DEVICE_CERT.len() + 32 + 1251 + 4 + 16 + 8
        );
    }

    #[test]
    fn recovery_challenge_layout() {
        let c = RecoveryChallenge {
            user_id: Id::from_bytes([1; 16]),
            recovery_id: Id::from_bytes([2; 16]),
            challenge: [3; 32],
        };
        let bytes = c.encode();
        let s = labels::RECOVERY_CHALLENGE.len();
        assert_eq!(bytes.len(), s + 64);
        assert_eq!(&bytes[..s], labels::RECOVERY_CHALLENGE.as_bytes());
        assert_eq!(&bytes[s + 32..], &[3; 32]);
    }

    #[test]
    fn version_record_writes_nil_for_absent_ids() {
        let rec = VersionRecord {
            entry_id: Id::from_bytes([1; 16]),
            version_id: Id::from_bytes([2; 16]),
            previous_version_id: None,
            ciphertext_sha256: [3; 32],
            meta_sha256: [4; 32],
            device_id: Id::from_bytes([5; 16]),
            source_version_id: Some(Id::from_bytes([6; 16])),
        };
        let bytes = rec.encode();
        let s = labels::VERSION.len();
        assert_eq!(bytes.len(), s + 16 * 5 + 64);
        assert_eq!(&bytes[s + 32..s + 48], &[0; 16]);
        assert_eq!(&bytes[s + 128..], &[6; 16]);
    }
}
