//! The chunk reader, with a real header and key: arbitrary chunk bytes,
//! lengths and last flags must be refused without panicking, and nothing
//! unauthenticated comes out.
#![no_main]

use std::sync::OnceLock;

use irondrive_crypto::format::chain::{ChainKind, ChainRecord, CHAIN_WRAP_LEN};
use irondrive_crypto::format::header::Header;
use irondrive_crypto::format::reader::{decrypt, open, BlobRef, StreamDecryptor};
use irondrive_crypto::format::writer::{start_derand, FileParams};
use irondrive_crypto::meta::{FileMeta, Metadata};
use irondrive_crypto::{Id, Key};
use libfuzzer_sys::fuzz_target;

const ENTRY: Id = Id::from_bytes([1; 16]);
const VERSION: Id = Id::from_bytes([2; 16]);

fn key() -> Key {
    Key::from_bytes([3; 32])
}

fn header() -> &'static Vec<u8> {
    static HEADER: OnceLock<Vec<u8>> = OnceLock::new();
    HEADER.get_or_init(|| {
        let chain = [
            ChainRecord {
                kind: ChainKind::VersionKey,
                child_id: VERSION,
                child_key_version: 0,
                parent_id: ENTRY,
                parent_key_version: 1,
                wrap: [0; CHAIN_WRAP_LEN],
            },
            ChainRecord {
                kind: ChainKind::NodeKey,
                child_id: ENTRY,
                child_key_version: 1,
                parent_id: Id::from_bytes([4; 16]),
                parent_key_version: 1,
                wrap: [0; CHAIN_WRAP_LEN],
            },
        ];
        let meta = Metadata::File(FileMeta {
            mime: "application/octet-stream".into(),
            mtime: 0,
            name: "f".into(),
            path: vec![],
            sha256: [0; 32],
            size: 70_000,
        });
        let params = FileParams {
            entry_id: ENTRY,
            version_id: VERSION,
            chunk_shift: 16,
            chain: &chain,
            metadata: &meta,
        };
        start_derand(&key(), &params, &[5; 32], &[6; 16]).unwrap().0
    })
}

fuzz_target!(|data: &[u8]| {
    let head = header();
    let parsed = Header::parse(head).unwrap();
    let want = BlobRef::content(ENTRY, VERSION);
    let mut stream = StreamDecryptor::new(open(&parsed, &key(), &want).unwrap());
    // Split the input into chunks: two length bytes and a last flag each.
    let mut rest = data;
    while rest.len() >= 3 {
        let len = usize::from(u16::from_be_bytes([rest[0], rest[1]])) % 70_000;
        let last = rest[2] & 1 == 1;
        rest = &rest[3..];
        let take = len.min(rest.len());
        let (chunk, tail) = rest.split_at(take);
        rest = tail;
        // A forged chunk must never decrypt.
        assert!(stream.push(chunk, last).is_err());
    }
    let mut blob = head.clone();
    blob.extend_from_slice(data);
    assert!(decrypt(&blob, &key(), &want).is_err());
});
