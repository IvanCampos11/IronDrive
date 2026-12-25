//! Tests of the `IDE1` writer and reader.

use std::vec;
use std::vec::Vec;

use super::chain::{ChainKind, ChainRecord, CHAIN_WRAP_LEN};
use super::header::Header;
use super::reader::{decrypt, open, unwrap_chain, BlobRef, StreamDecryptor};
use super::writer::{encrypt, encrypt_derand, start, start_derand, FileParams};
use crate::encode::Id;
use crate::error::Field;
use crate::keys::Key;
use crate::meta::{FileMeta, Metadata, RenditionMeta};
use crate::wrap::wrap;
use crate::Error;

pub(crate) const ENTRY: Id = Id::from_bytes([0xe0; 16]);
pub(crate) const VERSION: Id = Id::from_bytes([0x70; 16]);
const FOLDER: Id = Id::from_bytes([0xf0; 16]);
const ROOT: Id = Id::from_bytes([0x50; 16]);
const RENDITION: Id = Id::from_bytes([0x30; 16]);
/// The blobs the tests ask for.
pub(crate) const CONTENT: BlobRef = BlobRef::content(ENTRY, VERSION);
const THUMB: BlobRef = BlobRef::rendition(ENTRY, VERSION, RENDITION);

/// A space root, a folder, a file and a version, with real wraps.
pub(crate) struct Tree {
    pub root: Key,
    pub vk: Key,
    pub rendition_key: Key,
    pub chain: Vec<ChainRecord>,
    pub rendition_chain: Vec<ChainRecord>,
}

fn record(kind: ChainKind, child: (&Key, Id, u32), parent: (&Key, Id, u32)) -> ChainRecord {
    let mut r = ChainRecord {
        kind,
        child_id: child.1,
        child_key_version: child.2,
        parent_id: parent.1,
        parent_key_version: parent.2,
        wrap: [0; CHAIN_WRAP_LEN],
    };
    r.wrap = wrap(parent.0, child.0, &r.context()).unwrap();
    r
}

pub(crate) fn tree() -> Tree {
    let root = Key::from_bytes([1; 32]);
    let folder = Key::from_bytes([2; 32]);
    let file = Key::from_bytes([3; 32]);
    let vk = Key::from_bytes([4; 32]);
    let rendition_key = Key::from_bytes([5; 32]);
    let chain = vec![
        record(ChainKind::VersionKey, (&vk, VERSION, 0), (&file, ENTRY, 2)),
        record(ChainKind::NodeKey, (&file, ENTRY, 2), (&folder, FOLDER, 1)),
        record(ChainKind::NodeKey, (&folder, FOLDER, 1), (&root, ROOT, 3)),
    ];
    let mut rendition_chain = vec![record(
        ChainKind::RenditionKey,
        (&rendition_key, RENDITION, 0),
        (&vk, VERSION, 0),
    )];
    rendition_chain.extend_from_slice(&chain);
    Tree {
        root,
        vk,
        rendition_key,
        chain,
        rendition_chain,
    }
}

pub(crate) fn file_meta(size: u64) -> Metadata {
    Metadata::File(FileMeta {
        mime: "application/octet-stream".into(),
        mtime: 1_700_000_000_000,
        name: "data.bin".into(),
        path: vec!["Work".into()],
        sha256: [0; 32],
        size,
    })
}

fn thumb_meta() -> Metadata {
    Metadata::Rendition(RenditionMeta {
        height: 192,
        mime: "image/webp".into(),
        rendition: "thumb".into(),
        width: 256,
    })
}

pub(crate) fn data(len: usize) -> Vec<u8> {
    (0..len).map(|i| (i * 31 + 7) as u8).collect()
}

fn params<'a>(t: &'a Tree, meta: &'a Metadata, shift: u8) -> FileParams<'a> {
    FileParams {
        entry_id: ENTRY,
        version_id: VERSION,
        chunk_shift: shift,
        chain: if meta.is_rendition() {
            &t.rendition_chain
        } else {
            &t.chain
        },
        metadata: meta,
    }
}

#[test]
fn round_trips_around_chunk_boundaries() {
    let t = tree();
    let cs = 1usize << 16;
    for len in [0, 1, cs - 1, cs, cs + 1, 2 * cs - 1, 2 * cs, 2 * cs + 1] {
        let meta = file_meta(len as u64);
        let plain = data(len);
        let blob = encrypt(&t.vk, &params(&t, &meta, 16), &plain).unwrap();
        let header = Header::parse(&blob).unwrap();
        assert_eq!(
            header.layout().blob_len(len as u64),
            Some(blob.len() as u64)
        );
        let (m, out) = decrypt(&blob, &t.vk, &CONTENT).unwrap();
        assert_eq!(m, meta);
        assert_eq!(&out[..], &plain[..], "len {len}");
        // The space root key alone opens it through the chain.
        assert_eq!(unwrap_chain(header.chain(), &t.root).unwrap(), t.vk);
    }
}

#[test]
fn every_chunk_shift() {
    let t = tree();
    for shift in 16..=24u8 {
        let cs = 1usize << shift;
        let mut lens = vec![0, 1];
        if shift <= 18 {
            lens.push(cs + 1);
        }
        for len in lens {
            let meta = file_meta(len as u64);
            let blob = encrypt(&t.vk, &params(&t, &meta, shift), &data(len)).unwrap();
            assert_eq!(
                &decrypt(&blob, &t.vk, &CONTENT).unwrap().1[..],
                &data(len)[..]
            );
        }
    }
    for shift in [15u8, 25] {
        let meta = file_meta(0);
        assert!(matches!(
            encrypt(&t.vk, &params(&t, &meta, shift), &[]),
            Err(Error::UnsupportedFormat)
        ));
    }
}

#[test]
#[cfg_attr(
    debug_assertions,
    ignore = "16 MiB chunks are slow without optimisations"
)]
fn largest_chunk_shift_across_a_boundary() {
    let t = tree();
    let len = (1usize << 24) + 1;
    let meta = file_meta(len as u64);
    let blob = encrypt(&t.vk, &params(&t, &meta, 24), &data(len)).unwrap();
    assert_eq!(
        &decrypt(&blob, &t.vk, &CONTENT).unwrap().1[..],
        &data(len)[..]
    );
}

#[test]
fn renditions() {
    let t = tree();
    let meta = thumb_meta();
    let plain = data(5000);
    let blob = encrypt(&t.rendition_key, &params(&t, &meta, 16), &plain).unwrap();
    let header = Header::parse(&blob).unwrap();
    assert!(header.is_rendition());
    assert_eq!(header.rendition_id(), Some(&RENDITION));
    assert_eq!(
        unwrap_chain(header.chain(), &t.root).unwrap(),
        t.rendition_key
    );
    let (m, out) = decrypt(&blob, &t.rendition_key, &THUMB).unwrap();
    assert_eq!(m, meta);
    assert_eq!(&out[..], &plain[..]);
    // Rendition metadata with a content chain, and the other way round.
    let mut wrong = params(&t, &meta, 16);
    wrong.chain = &t.chain;
    assert!(matches!(
        encrypt(&t.rendition_key, &wrong, &plain),
        Err(Error::Malformed)
    ));
    let file = file_meta(1);
    let mut wrong = params(&t, &file, 16);
    wrong.chain = &t.rendition_chain;
    assert!(matches!(
        encrypt(&t.vk, &wrong, &[1]),
        Err(Error::Malformed)
    ));
}

#[test]
fn the_commitment_binds_the_key() {
    let t = tree();
    let meta = file_meta(3);
    let blob = encrypt(&t.vk, &params(&t, &meta, 16), &[1, 2, 3]).unwrap();
    let header = Header::parse(&blob).unwrap();
    assert!(matches!(
        open(&header, &t.root, &CONTENT),
        Err(Error::Commitment)
    ));
    assert!(matches!(
        open(&header, &t.rendition_key, &CONTENT),
        Err(Error::Commitment)
    ));
}

#[test]
fn every_header_byte_is_protected() {
    let t = tree();
    let meta = file_meta(3);
    let blob = encrypt(&t.vk, &params(&t, &meta, 16), &[1, 2, 3]).unwrap();
    let h = Header::parse(&blob).unwrap().len();
    for i in 0..h {
        let mut bad = blob.clone();
        bad[i] ^= 0x01;
        let result =
            Header::parse(&bad).and_then(|header| open(&header, &t.vk, &CONTENT).map(|_| ()));
        assert!(
            result.is_err(),
            "flipped bit in header byte {i} went unnoticed"
        );
    }
    // The IDs and the nonce seed are covered by the commitment.
    for i in [12, 27, 28, 43, 44, 75] {
        let mut bad = blob.clone();
        bad[i] ^= 0x80;
        let header = Header::parse(&bad);
        match header {
            Ok(header) => assert!(
                matches!(open(&header, &t.vk, &CONTENT), Err(Error::Commitment)),
                "byte {i}"
            ),
            Err(e) => assert_eq!(e, Error::Malformed, "byte {i}"),
        }
    }
}

/// A three-chunk blob (shift 16) and where its chunks are.
fn three_chunks(t: &Tree, version: Id, seed: &[u8; 32]) -> (Vec<u8>, usize, usize) {
    let len = 2 * (1 << 16) + 100;
    let meta = file_meta(len as u64);
    let mut chain = t.chain.clone();
    chain[0].child_id = version;
    let p = FileParams {
        version_id: version,
        chain: &chain,
        ..params(t, &meta, 16)
    };
    let blob = encrypt_derand(&t.vk, &p, &data(len), seed, &[6; 16]).unwrap();
    let h = Header::parse(&blob).unwrap().len();
    (blob, h, (1 << 16) + 16)
}

#[test]
fn chunks_cant_be_swapped_reordered_dropped_or_added() {
    let t = tree();
    let (a, h, full) = three_chunks(&t, VERSION, &[7; 32]);
    let other = Id::from_bytes([0x71; 16]);
    // Same key, nonce seed and metadata salt, another version: only the
    // header differs.
    let (b, hb, _) = three_chunks(&t, other, &[7; 32]);
    assert_eq!(hb, h);
    let chunk =
        |blob: &[u8], i: usize| blob[h + i * full..(h + (i + 1) * full).min(blob.len())].to_vec();
    let rebuild = |chunks: &[Vec<u8>]| -> Vec<u8> {
        let mut out = a[..h].to_vec();
        for c in chunks {
            out.extend_from_slice(c);
        }
        out
    };
    let [c0, c1, c2] = [chunk(&a, 0), chunk(&a, 1), chunk(&a, 2)];
    decrypt(
        &rebuild(&[c0.clone(), c1.clone(), c2.clone()]),
        &t.vk,
        &CONTENT,
    )
    .unwrap();
    let cases: Vec<(&str, Vec<u8>)> = vec![
        (
            "chunk from another version",
            rebuild(&[c0.clone(), chunk(&b, 1), c2.clone()]),
        ),
        ("reordered", rebuild(&[c1.clone(), c0.clone(), c2.clone()])),
        ("middle chunk dropped", rebuild(&[c0.clone(), c2.clone()])),
        ("last chunk dropped", rebuild(&[c0.clone(), c1.clone()])),
        (
            "extra chunk",
            rebuild(&[c0.clone(), c1.clone(), c2.clone(), c0.clone()]),
        ),
        ("truncated last chunk", a[..a.len() - 1].to_vec()),
    ];
    for (what, blob) in cases {
        assert!(decrypt(&blob, &t.vk, &CONTENT).is_err(), "{what}");
    }
    // Streaming: no last chunk, or something after it.
    let header = Header::parse(&a).unwrap();
    let mut s = StreamDecryptor::new(open(&header, &t.vk, &CONTENT).unwrap());
    s.push(&c0, false).unwrap();
    s.push(&c1, false).unwrap();
    assert!(matches!(s.finish(), Err(Error::Truncated)));
    let mut s = StreamDecryptor::new(open(&header, &t.vk, &CONTENT).unwrap());
    s.push(&c0, false).unwrap();
    s.push(&c1, false).unwrap();
    assert!(matches!(s.push(&c2, false), Err(Error::Malformed)));
    s.push(&c2, true).unwrap();
    assert!(matches!(s.push(&c2, true), Err(Error::TrailingData)));
    s.finish().unwrap();
    // A full chunk claimed as the last one fails authentication.
    let dec = open(&header, &t.vk, &CONTENT).unwrap();
    assert!(matches!(
        dec.decrypt_chunk(0, &c0, true),
        Err(Error::Decrypt)
    ));
    assert!(matches!(
        dec.decrypt_chunk(1, &c0, false),
        Err(Error::Decrypt)
    ));
    assert_eq!(
        &dec.decrypt_chunk(1, &c1, false).unwrap()[..],
        &data(2 * (1 << 16))[1 << 16..]
    );
}

#[test]
fn random_access() {
    let t = tree();
    let (blob, _, _) = three_chunks(&t, VERSION, &[8; 32]);
    let header = Header::parse(&blob).unwrap();
    let layout = header.layout();
    let dec = open(&header, &t.vk, &CONTENT).unwrap();
    let plain = data(2 * (1 << 16) + 100);
    let len = blob.len() as u64;
    for i in 0..layout.check_blob_len(len).unwrap() {
        let (stored, last) = layout.stored_chunk_len(len, i).unwrap();
        let at = layout.chunk_offset(i).unwrap() as usize;
        let chunk = dec
            .decrypt_chunk(i, &blob[at..at + stored as usize], last)
            .unwrap();
        let from = (i as usize) << 16;
        assert_eq!(&chunk[..], &plain[from..from + chunk.len()]);
    }
}

#[test]
fn padding_after_size() {
    let t = tree();
    // 10 bytes of data, padded with zeros into a second chunk.
    let mut plain = data(10);
    plain.resize((1 << 16) + 5, 0);
    let meta = file_meta(10);
    let blob = encrypt(&t.vk, &params(&t, &meta, 16), &plain).unwrap();
    assert_eq!(
        &decrypt(&blob, &t.vk, &CONTENT).unwrap().1[..],
        &data(10)[..]
    );
    // The writer refuses non-zero padding and plaintext shorter than size.
    let mut dirty = plain.clone();
    dirty[100] = 1;
    assert!(matches!(
        encrypt(&t.vk, &params(&t, &meta, 16), &dirty),
        Err(Error::TrailingData)
    ));
    let long = file_meta(20);
    assert!(matches!(
        encrypt(&t.vk, &params(&t, &long, 16), &data(10)),
        Err(Error::Truncated)
    ));
    // Blobs made anyway are refused by readers.
    let make = |meta: &Metadata, plain: &[u8]| {
        let (mut out, mut enc) =
            start_derand(&t.vk, &params(&t, meta, 16), &[3; 32], &[6; 16]).unwrap();
        enc.skip_size_checks();
        out.extend_from_slice(&enc.encrypt_chunk(plain, true).unwrap());
        out
    };
    let mut dirty = data(10);
    dirty.push(1);
    assert!(matches!(
        decrypt(&make(&meta, &dirty), &t.vk, &CONTENT),
        Err(Error::TrailingData)
    ));
    assert!(matches!(
        decrypt(&make(&long, &data(10)), &t.vk, &CONTENT),
        Err(Error::Truncated)
    ));
}

#[test]
fn encryptor_enforces_chunk_sizes() {
    let t = tree();
    let meta = file_meta(1 << 17);
    let (_, mut enc) = start(&t.vk, &params(&t, &meta, 16)).unwrap();
    assert!(matches!(
        enc.encrypt_chunk(&[0; 100], false),
        Err(Error::Malformed)
    ));
    assert!(matches!(
        enc.encrypt_chunk(&[0; (1 << 16) + 1], true),
        Err(Error::Malformed)
    ));
    enc.encrypt_chunk(&[0; 1 << 16], false).unwrap();
    enc.encrypt_chunk(&[0; 1 << 16], true).unwrap();
    assert!(enc.is_finished());
    assert!(matches!(
        enc.encrypt_chunk(&[], true),
        Err(Error::TrailingData)
    ));
}

#[test]
fn nonce_seeds_and_metadata_salts_are_random() {
    let t = tree();
    let meta = file_meta(1);
    let a = encrypt(&t.vk, &params(&t, &meta, 16), &[1]).unwrap();
    let b = encrypt(&t.vk, &params(&t, &meta, 16), &[1]).unwrap();
    let (a, b) = (Header::parse(&a).unwrap(), Header::parse(&b).unwrap());
    assert_ne!(a.nonce_seed(), b.nonce_seed());
    // Even under the same version key, the metadata is never encrypted twice
    // under one key.
    assert_ne!(a.enc_meta()[..16], b.enc_meta()[..16]);
}

#[test]
fn readers_refuse_a_blob_they_didnt_ask_for() {
    let t = tree();
    let meta = file_meta(3);
    let blob = encrypt(&t.vk, &params(&t, &meta, 16), &[1, 2, 3]).unwrap();
    let header = Header::parse(&blob).unwrap();
    let other = Id::from_bytes([0x99; 16]);
    let cases = [
        (BlobRef::content(other, VERSION), Field::EntryId),
        (BlobRef::content(ENTRY, other), Field::VersionId),
        (THUMB, Field::Rendition),
    ];
    for (want, field) in cases {
        assert!(matches!(
            open(&header, &t.vk, &want),
            Err(Error::Mismatch(f)) if f == field
        ));
        assert!(matches!(
            decrypt(&blob, &t.vk, &want),
            Err(Error::Mismatch(f)) if f == field
        ));
    }
    let thumb = encrypt(&t.rendition_key, &params(&t, &thumb_meta(), 16), &[9; 50]).unwrap();
    let header = Header::parse(&thumb).unwrap();
    assert!(matches!(
        open(&header, &t.rendition_key, &CONTENT),
        Err(Error::Mismatch(Field::Rendition))
    ));
    assert!(matches!(
        open(
            &header,
            &t.rendition_key,
            &BlobRef::rendition(ENTRY, VERSION, other)
        ),
        Err(Error::Mismatch(Field::RenditionId))
    ));
    open(&header, &t.rendition_key, &THUMB).unwrap();
}

#[test]
fn an_empty_last_chunk_after_full_ones_is_read() {
    // Writers use the shortest layout, but readers also accept this one
    // (§4.10).
    let t = tree();
    let len = 1usize << 16;
    let meta = file_meta(len as u64);
    let (mut blob, mut enc) =
        start_derand(&t.vk, &params(&t, &meta, 16), &[4; 32], &[6; 16]).unwrap();
    blob.extend_from_slice(&enc.encrypt_chunk(&data(len), false).unwrap());
    blob.extend_from_slice(&enc.encrypt_chunk(&[], true).unwrap());
    let header = Header::parse(&blob).unwrap();
    assert_eq!(header.layout().check_blob_len(blob.len() as u64), Ok(2));
    assert_eq!(
        &decrypt(&blob, &t.vk, &CONTENT).unwrap().1[..],
        &data(len)[..]
    );
}
