//! Key chains (§5.2).
//!
//! A chain is up to 64 records of 117 bytes:
//! `kind (1) ‖ child_id (16) ‖ child_key_version (4) ‖ parent_id (16) ‖
//! parent_key_version (4) ‖ wrap (76)`. They go upwards: each record's
//! parent is the next record's child, and the last one is wrapped by the
//! space root at some epoch. A content blob starts with kind 1, a rendition
//! with kind 3 followed by kind 1, and the rest are kind 2. The records are
//! the same bytes as the wraps stored in the database.

use alloc::vec::Vec;

use crate::encode::Id;
use crate::format::MAX_CHAIN_RECORDS;
use crate::{Error, Result};

/// Length of one record.
pub const CHAIN_RECORD_LEN: usize = 117;
/// Length of the wrap inside a record (§4.6).
pub const CHAIN_WRAP_LEN: usize = 76;

/// What a record wraps. The values are the wrap kinds of §4.6.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(u8)]
pub enum ChainKind {
    /// A version key under a file key version.
    VersionKey = 1,
    /// A node key version under a version of its parent's key.
    NodeKey = 2,
    /// A rendition key under its version key.
    RenditionKey = 3,
}

/// One record of a key chain.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ChainRecord {
    /// What it wraps.
    pub kind: ChainKind,
    /// Whose key is wrapped.
    pub child_id: Id,
    /// Which version of that key.
    pub child_key_version: u32,
    /// Whose key wraps it.
    pub parent_id: Id,
    /// Which version of the parent's key.
    pub parent_key_version: u32,
    /// The wrap.
    pub wrap: [u8; CHAIN_WRAP_LEN],
}

impl ChainRecord {
    /// Parse one record of exactly 117 bytes.
    pub fn parse(bytes: &[u8]) -> Result<Self> {
        if bytes.len() != CHAIN_RECORD_LEN {
            return Err(Error::Malformed);
        }
        let kind = match bytes[0] {
            1 => ChainKind::VersionKey,
            2 => ChainKind::NodeKey,
            3 => ChainKind::RenditionKey,
            _ => return Err(Error::Malformed),
        };
        let u32_at =
            |i: usize| u32::from_be_bytes([bytes[i], bytes[i + 1], bytes[i + 2], bytes[i + 3]]);
        let mut wrap = [0u8; CHAIN_WRAP_LEN];
        wrap.copy_from_slice(&bytes[41..]);
        Ok(ChainRecord {
            kind,
            child_id: Id::from_slice(&bytes[1..17])?,
            child_key_version: u32_at(17),
            parent_id: Id::from_slice(&bytes[21..37])?,
            parent_key_version: u32_at(37),
            wrap,
        })
    }

    /// The 117 bytes.
    pub fn to_bytes(&self) -> [u8; CHAIN_RECORD_LEN] {
        let mut out = [0u8; CHAIN_RECORD_LEN];
        out[0] = self.kind as u8;
        out[1..17].copy_from_slice(self.child_id.as_bytes());
        out[17..21].copy_from_slice(&self.child_key_version.to_be_bytes());
        out[21..37].copy_from_slice(self.parent_id.as_bytes());
        out[37..41].copy_from_slice(&self.parent_key_version.to_be_bytes());
        out[41..].copy_from_slice(&self.wrap);
        out
    }

    /// The wrap context the record's wrap was made with.
    #[cfg(feature = "client")]
    pub fn context(&self) -> crate::wrap::WrapContext {
        use crate::wrap::WrapKind;
        crate::wrap::WrapContext {
            kind: match self.kind {
                ChainKind::VersionKey => WrapKind::VersionKey,
                ChainKind::NodeKey => WrapKind::NodeKey,
                ChainKind::RenditionKey => WrapKind::RenditionKey,
            },
            child_id: self.child_id,
            child_key_version: self.child_key_version,
            parent_id: self.parent_id,
            parent_key_version: self.parent_key_version,
        }
    }
}

/// Parse a key chain and check its rules.
pub fn parse_chain(
    bytes: &[u8],
    rendition: bool,
    entry_id: &Id,
    version_id: &Id,
) -> Result<Vec<ChainRecord>> {
    if !bytes.len().is_multiple_of(CHAIN_RECORD_LEN) {
        return Err(Error::Malformed);
    }
    let records = bytes
        .chunks(CHAIN_RECORD_LEN)
        .map(ChainRecord::parse)
        .collect::<Result<Vec<_>>>()?;
    check_chain(&records, rendition, entry_id, version_id)?;
    Ok(records)
}

/// The rules of §5.2:
///
/// - 1 to 64 records, linked upwards (parent of each = child of the next,
///   key versions included).
/// - Content: the first record is kind 1 and wraps this version (key version
///   0) under a version of this entry's file key.
/// - Rendition: the first record is kind 3, wrapping a rendition key (key
///   version 0) under this version's key (key version 0), then the version's
///   own kind 1 record.
/// - Everything after that is kind 2, and at least one such record exists
///   (the file key has to be wrapped by something).
pub fn check_chain(
    records: &[ChainRecord],
    rendition: bool,
    entry_id: &Id,
    version_id: &Id,
) -> Result<()> {
    if records.is_empty() || records.len() > MAX_CHAIN_RECORDS {
        return Err(Error::Malformed);
    }
    let version_index = usize::from(rendition);
    if records.len() < version_index + 2 {
        return Err(Error::Malformed);
    }
    if rendition {
        let r = &records[0];
        let ok = r.kind == ChainKind::RenditionKey
            && r.child_key_version == 0
            && r.parent_id == *version_id
            && r.parent_key_version == 0;
        if !ok {
            return Err(Error::Malformed);
        }
    }
    let v = &records[version_index];
    let ok = v.kind == ChainKind::VersionKey
        && v.child_id == *version_id
        && v.child_key_version == 0
        && v.parent_id == *entry_id;
    if !ok {
        return Err(Error::Malformed);
    }
    if records[version_index + 1..]
        .iter()
        .any(|r| r.kind != ChainKind::NodeKey)
    {
        return Err(Error::Malformed);
    }
    for pair in records.windows(2) {
        if pair[0].parent_id != pair[1].child_id
            || pair[0].parent_key_version != pair[1].child_key_version
        {
            return Err(Error::Malformed);
        }
    }
    Ok(())
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;

    pub(crate) const ENTRY: Id = Id::from_bytes([0xe0; 16]);
    pub(crate) const VERSION: Id = Id::from_bytes([0x70; 16]);
    pub(crate) const FOLDER: Id = Id::from_bytes([0xf0; 16]);
    pub(crate) const ROOT: Id = Id::from_bytes([0x50; 16]);
    pub(crate) const RENDITION: Id = Id::from_bytes([0x30; 16]);

    pub(crate) fn record(kind: ChainKind, child: Id, cv: u32, parent: Id, pv: u32) -> ChainRecord {
        ChainRecord {
            kind,
            child_id: child,
            child_key_version: cv,
            parent_id: parent,
            parent_key_version: pv,
            wrap: [kind as u8; CHAIN_WRAP_LEN],
        }
    }

    /// version → file (entry) → folder → root at epoch 3.
    pub(crate) fn content_chain() -> Vec<ChainRecord> {
        std::vec![
            record(ChainKind::VersionKey, VERSION, 0, ENTRY, 2),
            record(ChainKind::NodeKey, ENTRY, 2, FOLDER, 1),
            record(ChainKind::NodeKey, FOLDER, 1, ROOT, 3),
        ]
    }

    pub(crate) fn rendition_chain() -> Vec<ChainRecord> {
        let mut chain = std::vec![record(ChainKind::RenditionKey, RENDITION, 0, VERSION, 0)];
        chain.extend(content_chain());
        chain
    }

    #[test]
    fn records_round_trip() {
        let r = content_chain()[1];
        let bytes = r.to_bytes();
        assert_eq!(bytes[0], 2);
        assert_eq!(ChainRecord::parse(&bytes).unwrap(), r);
        for bad_kind in [0u8, 4, 5, 6, 255] {
            let mut b = bytes;
            b[0] = bad_kind;
            assert_eq!(ChainRecord::parse(&b), Err(Error::Malformed));
        }
        assert_eq!(ChainRecord::parse(&bytes[..116]), Err(Error::Malformed));
    }

    #[test]
    fn valid_chains() {
        let bytes: Vec<u8> = content_chain().iter().flat_map(|r| r.to_bytes()).collect();
        assert_eq!(
            parse_chain(&bytes, false, &ENTRY, &VERSION).unwrap(),
            content_chain()
        );
        check_chain(&rendition_chain(), true, &ENTRY, &VERSION).unwrap();
        check_chain(&content_chain()[..2], false, &ENTRY, &VERSION).unwrap();
    }

    #[test]
    fn broken_chains() {
        let check = |c: &[ChainRecord], rendition| check_chain(c, rendition, &ENTRY, &VERSION);
        assert_eq!(check(&[], false), Err(Error::Malformed));
        // Only the version record: the file key isn't wrapped by anything.
        assert_eq!(check(&content_chain()[..1], false), Err(Error::Malformed));
        // Content chain read as a rendition, and the other way round.
        assert_eq!(check(&content_chain(), true), Err(Error::Malformed));
        assert_eq!(check(&rendition_chain(), false), Err(Error::Malformed));
        // Another version or entry.
        assert_eq!(
            check_chain(&content_chain(), false, &FOLDER, &VERSION),
            Err(Error::Malformed)
        );
        assert_eq!(
            check_chain(&content_chain(), false, &ENTRY, &FOLDER),
            Err(Error::Malformed)
        );
        // A broken link: parent key version doesn't match the next child.
        let mut c = content_chain();
        c[1].parent_key_version = 9;
        assert_eq!(check(&c, false), Err(Error::Malformed));
        let mut c = content_chain();
        c[2].child_id = ROOT;
        assert_eq!(check(&c, false), Err(Error::Malformed));
        // Wrong kinds.
        let mut c = content_chain();
        c[2].kind = ChainKind::VersionKey;
        assert_eq!(check(&c, false), Err(Error::Malformed));
        let mut c = rendition_chain();
        c[0].parent_key_version = 1;
        assert_eq!(check(&c, true), Err(Error::Malformed));
        // Too long: 65 records.
        let mut c = content_chain();
        while c.len() < MAX_CHAIN_RECORDS + 1 {
            let last = *c.last().unwrap();
            c.push(record(
                ChainKind::NodeKey,
                last.parent_id,
                last.parent_key_version,
                last.parent_id,
                1,
            ));
        }
        assert_eq!(check(&c, false), Err(Error::Malformed));
        c.truncate(MAX_CHAIN_RECORDS);
        check(&c, false).unwrap();
        // Trailing bytes after the last record.
        let mut bytes: Vec<u8> = content_chain().iter().flat_map(|r| r.to_bytes()).collect();
        bytes.push(0);
        assert_eq!(
            parse_chain(&bytes, false, &ENTRY, &VERSION),
            Err(Error::Malformed)
        );
    }
}
