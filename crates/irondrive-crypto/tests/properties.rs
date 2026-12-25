//! Property tests (§19.2): round trips for sizes around chunk boundaries,
//! every allowed chunk shift, padded files, and inputs split in any way.

use irondrive_crypto::check::{check_blob, BlobChecker, BlobKind, Expected};
use irondrive_crypto::format::chain::{ChainKind, ChainRecord, CHAIN_WRAP_LEN};
use irondrive_crypto::format::header::Header;
use irondrive_crypto::format::reader::{decrypt, open, unwrap_chain, BlobRef, StreamDecryptor};
use irondrive_crypto::format::writer::{encrypt_derand, FileParams};
use irondrive_crypto::meta::{FileMeta, Metadata};
use irondrive_crypto::names::{decrypt_name, encrypt_name, name_mac, name_mac_key, NameContext};
use irondrive_crypto::wrap::{unwrap, wrap, WrapContext, WrapKind};
use irondrive_crypto::{Id, Key};
use proptest::prelude::*;
use sha2::{Digest, Sha256};

const ENTRY: Id = Id::from_bytes([0xe0; 16]);
const VERSION: Id = Id::from_bytes([0x70; 16]);
const ROOT: Id = Id::from_bytes([0x50; 16]);
const WANT: BlobRef = BlobRef::content(ENTRY, VERSION);

struct Tree {
    root: Key,
    vk: Key,
    chain: Vec<ChainRecord>,
}

fn tree(seed: u8) -> Tree {
    let root = Key::from_bytes([seed; 32]);
    let file = Key::from_bytes([seed ^ 0x55; 32]);
    let vk = Key::from_bytes([seed ^ 0xaa; 32]);
    let mut records = vec![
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
            parent_id: ROOT,
            parent_key_version: 7,
            wrap: [0; CHAIN_WRAP_LEN],
        },
    ];
    records[0].wrap = wrap(&file, &vk, &records[0].context()).unwrap();
    records[1].wrap = wrap(&root, &file, &records[1].context()).unwrap();
    Tree {
        root,
        vk,
        chain: records,
    }
}

fn data(len: usize, salt: u8) -> Vec<u8> {
    (0..len)
        .map(|i| (i as u8).wrapping_mul(31).wrapping_add(salt))
        .collect()
}

fn meta(size: u64) -> Metadata {
    Metadata::File(FileMeta {
        mime: "application/octet-stream".into(),
        mtime: 0,
        name: "f".into(),
        path: vec![],
        sha256: [0; 32],
        size,
    })
}

fn make(t: &Tree, shift: u8, plain: &[u8], size: u64) -> Vec<u8> {
    let m = meta(size);
    let p = FileParams {
        entry_id: ENTRY,
        version_id: VERSION,
        chunk_shift: shift,
        chain: &t.chain,
        metadata: &m,
    };
    encrypt_derand(&t.vk, &p, plain, &[shift; 32], &[shift; 16]).unwrap()
}

/// Sizes around multiples of the chunk size: k·2^s + delta.
fn sizes(shift: u8) -> impl Strategy<Value = usize> {
    let cs = 1usize << shift;
    (0usize..4, -3i64..=3).prop_map(move |(k, d)| ((k * cs) as i64 + d).max(0) as usize)
}

proptest! {
    #![proptest_config(ProptestConfig::with_cases(48))]

    #[test]
    fn files_round_trip_around_chunk_boundaries(len in sizes(16), salt in any::<u8>()) {
        let t = tree(salt);
        let plain = data(len, salt);
        let blob = make(&t, 16, &plain, len as u64);
        let header = Header::parse(&blob).unwrap();
        prop_assert_eq!(header.layout().blob_len(len as u64), Some(blob.len() as u64));
        prop_assert_eq!(&decrypt(&blob, &t.vk, &WANT).unwrap().1[..], &plain[..]);
        prop_assert_eq!(unwrap_chain(header.chain(), &t.root).unwrap(), t.vk.clone());
    }

    #[test]
    fn padded_files_return_exactly_size_bytes(len in 0usize..3000, pad in 0usize..140_000) {
        let t = tree(1);
        let mut plain = data(len, 3);
        plain.resize(len + pad, 0);
        let blob = make(&t, 16, &plain, len as u64);
        let (_, out) = decrypt(&blob, &t.vk, &WANT).unwrap();
        prop_assert_eq!(&out[..], &data(len, 3)[..]);
    }

    #[test]
    fn streaming_and_random_access_agree(len in sizes(16)) {
        let t = tree(2);
        let plain = data(len, 9);
        let blob = make(&t, 16, &plain, len as u64);
        let header = Header::parse(&blob).unwrap();
        let layout = header.layout();
        let total = blob.len() as u64;
        let n = layout.check_blob_len(total).unwrap();
        let dec = open(&header, &t.vk, &WANT).unwrap();
        let mut stream = StreamDecryptor::new(open(&header, &t.vk, &WANT).unwrap());
        let mut out = Vec::new();
        for i in 0..n {
            let (stored, last) = layout.stored_chunk_len(total, i).unwrap();
            let at = layout.chunk_offset(i).unwrap() as usize;
            let chunk = &blob[at..at + stored as usize];
            let alone = dec.decrypt_chunk(i, chunk, last).unwrap();
            let streamed = stream.push(chunk, last).unwrap();
            prop_assert_eq!(&alone[..], &streamed[..]);
            out.extend_from_slice(&streamed);
        }
        stream.finish().unwrap();
        prop_assert_eq!(out, plain);
    }

    #[test]
    fn the_checker_takes_any_split(len in 0usize..200_000, cuts in proptest::collection::vec(1usize..70_000, 0..8)) {
        let t = tree(4);
        let blob = make(&t, 16, &data(len, 5), len as u64);
        let header = Header::parse(&blob).unwrap();
        let expected = Expected {
            entry_id: ENTRY,
            version_id: VERSION,
            kind: BlobKind::Content,
            enc_meta: header.enc_meta(),
            declared_len: blob.len() as u64,
            content_digest: Sha256::digest(&blob).into(),
        };
        let whole = check_blob(&blob, &expected).unwrap();
        let mut checker = BlobChecker::new();
        let mut rest = &blob[..];
        for cut in cuts {
            let (a, b) = rest.split_at(cut.min(rest.len()));
            checker.update(a).unwrap();
            rest = b;
        }
        checker.update(rest).unwrap();
        prop_assert_eq!(checker.finish(&expected).unwrap(), whole);
    }

    #[test]
    fn headers_never_panic(bytes in proptest::collection::vec(any::<u8>(), 0..1500)) {
        let _ = Header::parse(&bytes);
        let _ = Header::header_len(&bytes);
    }

    #[test]
    fn wraps_round_trip(parent in any::<[u8; 32]>(), child in any::<[u8; 32]>(), kind in 1u8..=6, cv in any::<u32>(), pv in any::<u32>()) {
        let ctx = WrapContext {
            kind: WrapKind::from_u8(kind).unwrap(),
            child_id: VERSION,
            child_key_version: cv,
            parent_id: ENTRY,
            parent_key_version: pv,
        };
        let (parent, child) = (Key::from_bytes(parent), Key::from_bytes(child));
        let w = wrap(&parent, &child, &ctx).unwrap();
        prop_assert_eq!(unwrap(&parent, &w, &ctx).unwrap(), child);
        let mut moved = ctx;
        moved.parent_key_version = pv.wrapping_add(1);
        prop_assert!(unwrap(&parent, &w, &moved).is_err());
    }

    #[test]
    fn names_round_trip(chars in proptest::collection::vec(prop::sample::select(vec!['a', 'Z', '0', ' ', '.', '-', '_', 'é', 'ß', '漢', '📷']), 1..60), v in any::<u32>()) {
        let name: String = chars.into_iter().collect();
        prop_assume!(name != "." && name != ".." && name.len() <= 255);
        let key = Key::from_bytes([9; 32]);
        let ctx = NameContext { entry_id: ENTRY, parent_id: ROOT, parent_key_version: v };
        let enc = encrypt_name(&key, &ctx, &name).unwrap();
        prop_assert_eq!((enc.len() - 44) % 32, 0);
        prop_assert_eq!(decrypt_name(&key, &ctx, &enc).unwrap(), name.clone());
        let mk = name_mac_key(&key);
        prop_assert_eq!(name_mac(&mk, &name).unwrap(), name_mac(&mk, &name).unwrap());
    }
}

#[test]
fn every_chunk_shift_at_the_boundary() {
    let t = tree(7);
    for shift in 16..=24u8 {
        let cs = 1usize << shift;
        // Big shifts only at small sizes, to keep the run short.
        let lens: Vec<usize> = if shift <= 19 {
            vec![0, 1, cs - 1, cs, cs + 1]
        } else {
            vec![0, 1, 1000]
        };
        for len in lens {
            let plain = data(len, shift);
            let blob = make(&t, shift, &plain, len as u64);
            assert_eq!(
                &decrypt(&blob, &t.vk, &WANT).unwrap().1[..],
                &plain[..],
                "shift {shift}, len {len}"
            );
        }
    }
}
