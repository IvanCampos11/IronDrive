//! Account slots (§4.1): the ways to open an account root key (ARK).
//!
//! Device, recovery, contact and organisation slots are seals (§4.7) of the
//! ARK, with the `info` from the registry (§4.8). The password slot is a
//! wrap (§4.6) of the ARK under the password-slot key (§11.3), with
//! [`WrapKind::PasswordSlot`]: child = user ID and ARK version, parent = slot
//! ID and KDF version. Every slot row is signed by the account key.
//!
//! With the `verify` feature alone, only the slot rows are here: their
//! encoding, shape checks and signature checks.

use alloc::vec::Vec;

use crate::encode::{labels, Encoder, Id};
#[cfg(feature = "client")]
use crate::kdf::KDF_V1;
#[cfg(feature = "client")]
use crate::keys::Key;
use crate::records::{contact_slot_info, device_slot_info, org_slot_info, recovery_slot_info};
#[cfg(feature = "client")]
use crate::seal::{self, KemPublicKey, KemSecretKey};
use crate::seal::{SealParts, KEM_XWING, KEY_SEAL_LEN};
use crate::sign::VerifyingKey;
#[cfg(feature = "client")]
use crate::sign::{SigningKey, SIGNATURE_LEN};
use crate::wrap::WRAP_LEN;
#[cfg(feature = "client")]
use crate::wrap::{self, WrapContext, WrapKind};
use crate::{Error, Result};

/// The kinds of slot.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(u8)]
pub enum SlotKind {
    /// Sealed to a device.
    Device = 1,
    /// Wrapped under a key from the password.
    Password = 2,
    /// Sealed to the recovery key's public key.
    Recovery = 3,
    /// Sealed to a trusted contact's account key.
    Contact = 4,
    /// Sealed to the organisation's escrow key.
    Org = 5,
}

impl SlotKind {
    /// The kind from its byte.
    pub fn from_u8(value: u8) -> Result<Self> {
        Ok(match value {
            1 => SlotKind::Device,
            2 => SlotKind::Password,
            3 => SlotKind::Recovery,
            4 => SlotKind::Contact,
            5 => SlotKind::Org,
            _ => return Err(Error::UnsupportedFormat),
        })
    }
}

/// Who a public-key slot is sealed to.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SlotRecipient {
    /// A device.
    Device {
        /// The device.
        device_id: Id,
    },
    /// The recovery key.
    Recovery {
        /// The recovery key row.
        recovery_id: Id,
    },
    /// A trusted contact.
    Contact {
        /// The contact's account.
        contact_id: Id,
        /// The key version of the contact's bundle.
        contact_key_version: u32,
    },
    /// The organisation escrow key.
    Org {
        /// The escrow key.
        escrow_key_id: Id,
    },
}

impl SlotRecipient {
    /// The slot kind.
    pub fn kind(&self) -> SlotKind {
        match self {
            SlotRecipient::Device { .. } => SlotKind::Device,
            SlotRecipient::Recovery { .. } => SlotKind::Recovery,
            SlotRecipient::Contact { .. } => SlotKind::Contact,
            SlotRecipient::Org { .. } => SlotKind::Org,
        }
    }

    /// The recipient's ID.
    pub fn id(&self) -> Id {
        match *self {
            SlotRecipient::Device { device_id } => device_id,
            SlotRecipient::Recovery { recovery_id } => recovery_id,
            SlotRecipient::Contact { contact_id, .. } => contact_id,
            SlotRecipient::Org { escrow_key_id } => escrow_key_id,
        }
    }

    /// The recipient's key version (0 except for contacts).
    pub fn key_version(&self) -> u32 {
        match *self {
            SlotRecipient::Contact {
                contact_key_version,
                ..
            } => contact_key_version,
            _ => 0,
        }
    }

    /// The seal `info` from the registry (§4.8).
    pub fn info(&self, user_id: &Id, ark_version: u32) -> Vec<u8> {
        match self {
            SlotRecipient::Device { device_id } => {
                device_slot_info(user_id, device_id, ark_version)
            }
            SlotRecipient::Recovery { recovery_id } => {
                recovery_slot_info(user_id, recovery_id, ark_version)
            }
            SlotRecipient::Contact {
                contact_id,
                contact_key_version,
            } => contact_slot_info(user_id, contact_id, *contact_key_version, ark_version),
            SlotRecipient::Org { escrow_key_id } => {
                org_slot_info(user_id, escrow_key_id, ark_version)
            }
        }
    }
}

/// Seal the ARK into a slot for `recipient`, whose public key is `to`.
#[cfg(feature = "client")]
pub fn seal_slot(
    to: &KemPublicKey,
    recipient: &SlotRecipient,
    user_id: &Id,
    ark_version: u32,
    ark: &Key,
) -> Result<Vec<u8>> {
    seal::seal_key(to, &recipient.info(user_id, ark_version), ark)
}

/// [`seal_slot`] with fixed encapsulation randomness, for test vectors.
#[cfg(all(feature = "client", any(test, feature = "hazmat")))]
pub fn seal_slot_derand(
    to: &KemPublicKey,
    recipient: &SlotRecipient,
    user_id: &Id,
    ark_version: u32,
    ark: &Key,
    randomness: &[u8; seal::ENCAP_RANDOMNESS_LEN],
) -> Result<Vec<u8>> {
    seal::seal_key_derand(to, &recipient.info(user_id, ark_version), ark, randomness)
}

/// Open a public-key slot with the recipient's private key.
#[cfg(feature = "client")]
pub fn open_slot(
    with: &KemSecretKey,
    recipient: &SlotRecipient,
    user_id: &Id,
    ark_version: u32,
    sealed: &[u8],
) -> Result<Key> {
    seal::open_key(with, &recipient.info(user_id, ark_version), sealed)
}

/// The wrap context of a password slot.
#[cfg(feature = "client")]
pub fn password_slot_context(user_id: &Id, slot_id: &Id, ark_version: u32) -> WrapContext {
    WrapContext {
        kind: WrapKind::PasswordSlot,
        child_id: *user_id,
        child_key_version: ark_version,
        parent_id: *slot_id,
        parent_key_version: u32::from(KDF_V1),
    }
}

/// Wrap the ARK under the password-slot key.
#[cfg(feature = "client")]
pub fn wrap_password_slot(
    slot_key: &Key,
    user_id: &Id,
    slot_id: &Id,
    ark_version: u32,
    ark: &Key,
) -> Result<[u8; WRAP_LEN]> {
    wrap::wrap(
        slot_key,
        ark,
        &password_slot_context(user_id, slot_id, ark_version),
    )
}

/// Open a password slot. A wrong password gives [`Error::Decrypt`].
#[cfg(feature = "client")]
pub fn open_password_slot(
    slot_key: &Key,
    user_id: &Id,
    slot_id: &Id,
    ark_version: u32,
    wrapped: &[u8],
) -> Result<Key> {
    wrap::unwrap(
        slot_key,
        wrapped,
        &password_slot_context(user_id, slot_id, ark_version),
    )
}

/// A slot row (§4.1). The account key signs [`SlotRecord::encode`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SlotRecord {
    /// The slot.
    pub slot_id: Id,
    /// The account.
    pub user_id: Id,
    /// The kind.
    pub kind: SlotKind,
    /// Which ARK it opens.
    pub ark_version: u32,
    /// Device, recovery key, contact or escrow key ID. [`Id::NIL`] for the
    /// password slot.
    pub recipient_id: Id,
    /// The contact's key version, otherwise 0.
    pub recipient_key_version: u32,
    /// `0x647a`, or 0 for the password slot.
    pub kem_id: u16,
    /// The seal (1175 bytes) or the password wrap (76 bytes).
    pub sealed_ark: Vec<u8>,
    /// The device that made the slot.
    pub created_by_device: Id,
}

impl SlotRecord {
    /// `"irondrive/v1/account-slot" ‖ slot_id ‖ user_id ‖ kind ‖ ark_version ‖
    /// recipient_id ‖ recipient_key_version ‖ kem_id ‖ sealed_ark
    /// (length-prefixed) ‖ created_by_device`.
    pub fn encode(&self) -> Result<Vec<u8>> {
        Ok(Encoder::new(labels::ACCOUNT_SLOT)
            .id(&self.slot_id)
            .id(&self.user_id)
            .u8(self.kind as u8)
            .u32(self.ark_version)
            .id(&self.recipient_id)
            .u32(self.recipient_key_version)
            .u16(self.kem_id)
            .var(&self.sealed_ark)?
            .id(&self.created_by_device)
            .finish())
    }

    /// Checks that need no key: the fields fit the kind, and a seal has a
    /// known format and the right length.
    pub fn check_shape(&self) -> Result<()> {
        match self.kind {
            SlotKind::Password => {
                if self.kem_id != 0
                    || !self.recipient_id.is_nil()
                    || self.recipient_key_version != 0
                    || self.sealed_ark.len() != WRAP_LEN
                {
                    return Err(Error::Malformed);
                }
            }
            kind => {
                if self.kem_id != KEM_XWING {
                    return Err(Error::UnsupportedKem);
                }
                SealParts::parse(&self.sealed_ark)?;
                if self.sealed_ark.len() != KEY_SEAL_LEN || self.recipient_id.is_nil() {
                    return Err(Error::Malformed);
                }
                if kind != SlotKind::Contact && self.recipient_key_version != 0 {
                    return Err(Error::Malformed);
                }
            }
        }
        Ok(())
    }

    /// Sign the row with the account key.
    #[cfg(feature = "client")]
    pub fn sign(&self, account: &SigningKey) -> Result<[u8; SIGNATURE_LEN]> {
        self.check_shape()?;
        Ok(account.sign(&self.encode()?))
    }

    /// Check the row's signature.
    pub fn verify(&self, account: &VerifyingKey, signature: &[u8]) -> Result<()> {
        self.check_shape()?;
        account.verify(&self.encode()?, signature)
    }
}

#[cfg(all(test, feature = "client"))]
mod tests {
    use super::*;

    const USER: Id = Id::from_bytes([1; 16]);
    const DEVICE: Id = Id::from_bytes([2; 16]);
    const SLOT: Id = Id::from_bytes([3; 16]);

    #[test]
    fn public_key_slots_round_trip_and_bind_their_info() {
        let device = KemSecretKey::from_seed(Key::from_bytes([9; 32])).unwrap();
        let ark = Key::from_bytes([5; 32]);
        let recipient = SlotRecipient::Device { device_id: DEVICE };
        let s = seal_slot(device.public_key(), &recipient, &USER, 1, &ark).unwrap();
        assert_eq!(open_slot(&device, &recipient, &USER, 1, &s).unwrap(), ark);
        // Same key, but a slot for another device, user, ARK version or kind.
        let others = [
            (SlotRecipient::Device { device_id: SLOT }, USER, 1),
            (recipient, SLOT, 1),
            (recipient, USER, 2),
            (
                SlotRecipient::Recovery {
                    recovery_id: DEVICE,
                },
                USER,
                1,
            ),
            (
                SlotRecipient::Org {
                    escrow_key_id: DEVICE,
                },
                USER,
                1,
            ),
            (
                SlotRecipient::Contact {
                    contact_id: DEVICE,
                    contact_key_version: 0,
                },
                USER,
                1,
            ),
        ];
        for (r, user, v) in others {
            assert_eq!(
                open_slot(&device, &r, &user, v, &s),
                Err(Error::Decrypt),
                "{r:?}"
            );
        }
    }

    #[test]
    fn password_slot_round_trip() {
        let slot_key = Key::from_bytes([6; 32]);
        let ark = Key::from_bytes([5; 32]);
        let w = wrap_password_slot(&slot_key, &USER, &SLOT, 1, &ark).unwrap();
        assert_eq!(
            open_password_slot(&slot_key, &USER, &SLOT, 1, &w).unwrap(),
            ark
        );
        assert_eq!(
            open_password_slot(&Key::from_bytes([7; 32]), &USER, &SLOT, 1, &w),
            Err(Error::Decrypt)
        );
        assert_eq!(
            open_password_slot(&slot_key, &USER, &DEVICE, 1, &w),
            Err(Error::Decrypt)
        );
    }

    #[test]
    fn slot_records_are_signed_and_checked() {
        let account = SigningKey::from_seed(&Key::from_bytes([8; 32]));
        let device = KemSecretKey::from_seed(Key::from_bytes([9; 32])).unwrap();
        let recipient = SlotRecipient::Device { device_id: DEVICE };
        let sealed = seal_slot(
            device.public_key(),
            &recipient,
            &USER,
            1,
            &Key::from_bytes([5; 32]),
        )
        .unwrap();
        let record = SlotRecord {
            slot_id: SLOT,
            user_id: USER,
            kind: SlotKind::Device,
            ark_version: 1,
            recipient_id: DEVICE,
            recipient_key_version: 0,
            kem_id: KEM_XWING,
            sealed_ark: sealed,
            created_by_device: DEVICE,
        };
        let sig = record.sign(&account).unwrap();
        record.verify(&account.verifying_key(), &sig).unwrap();
        let mut changed = record.clone();
        changed.ark_version = 2;
        assert_eq!(
            changed.verify(&account.verifying_key(), &sig),
            Err(Error::BadSignature)
        );
        let mut classic = record.clone();
        classic.kem_id = 0x0020;
        assert_eq!(classic.check_shape(), Err(Error::UnsupportedKem));
        let mut short = record.clone();
        short.sealed_ark.pop();
        assert_eq!(short.check_shape(), Err(Error::Malformed));
        let password = SlotRecord {
            kind: SlotKind::Password,
            recipient_id: Id::NIL,
            kem_id: 0,
            sealed_ark: std::vec![0; WRAP_LEN],
            ..record
        };
        password.check_shape().unwrap();
        for k in 1..=5 {
            assert_eq!(SlotKind::from_u8(k).unwrap() as u8, k);
        }
        assert_eq!(SlotKind::from_u8(6), Err(Error::UnsupportedFormat));
    }
}
