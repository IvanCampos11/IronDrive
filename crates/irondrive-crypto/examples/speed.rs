//! Native speed of the main operations, as a Markdown table.
//!
//! `cargo run -p irondrive-crypto --release --example speed`

use std::hint::black_box;
use std::time::Instant;

use irondrive_crypto::format::chain::{ChainKind, ChainRecord, CHAIN_WRAP_LEN};
use irondrive_crypto::format::header::Header;
use irondrive_crypto::format::reader::{open, BlobRef};
use irondrive_crypto::format::writer::{start, FileParams};
use irondrive_crypto::kdf::{password_keys, KDF_V1};
use irondrive_crypto::meta::{FileMeta, Metadata};
use irondrive_crypto::seal::{open_key, seal_key, KemSecretKey};
use irondrive_crypto::sign::SigningKey;
use irondrive_crypto::{Id, Key};

fn per_op(n: u32, mut f: impl FnMut()) -> f64 {
    let t = Instant::now();
    for _ in 0..n {
        f();
    }
    t.elapsed().as_secs_f64() * 1000.0 / f64::from(n)
}

fn main() {
    let seed = Key::generate().unwrap();
    let kem = KemSecretKey::from_seed(seed.clone()).unwrap();
    let ark = Key::generate().unwrap();
    let sealed = seal_key(kem.public_key(), b"info", &ark).unwrap();
    let signer = SigningKey::from_seed(&seed);
    let public = signer.verifying_key();
    let sig = signer.sign(b"message");

    let mut rows = vec![
        (
            "X-Wing key pair from seed",
            per_op(200, || {
                black_box(KemSecretKey::from_seed(seed.clone()).unwrap());
            }),
            "ms",
        ),
        (
            "Seal a 32-byte key",
            per_op(200, || {
                black_box(seal_key(kem.public_key(), b"info", &ark).unwrap());
            }),
            "ms",
        ),
        (
            "Open a seal",
            per_op(200, || {
                black_box(open_key(&kem, b"info", &sealed).unwrap());
            }),
            "ms",
        ),
        (
            "Ed25519 sign",
            per_op(500, || {
                black_box(signer.sign(b"message"));
            }),
            "ms",
        ),
        (
            "Ed25519 verify",
            per_op(500, || public.verify(b"message", &sig).unwrap()),
            "ms",
        ),
        (
            "Argon2id, KDF v1 (64 MiB, t=3)",
            per_op(3, || {
                black_box(password_keys(KDF_V1, "correct horse battery staple", &[1; 16]).unwrap());
            }),
            "ms",
        ),
    ];

    let entry = Id::from_bytes([1; 16]);
    let version = Id::from_bytes([2; 16]);
    let chain = [
        ChainRecord {
            kind: ChainKind::VersionKey,
            child_id: version,
            child_key_version: 0,
            parent_id: entry,
            parent_key_version: 1,
            wrap: [0; CHAIN_WRAP_LEN],
        },
        ChainRecord {
            kind: ChainKind::NodeKey,
            child_id: entry,
            child_key_version: 1,
            parent_id: Id::from_bytes([3; 16]),
            parent_key_version: 1,
            wrap: [0; CHAIN_WRAP_LEN],
        },
    ];
    let chunks = 64u32;
    let meta = Metadata::File(FileMeta {
        mime: "application/octet-stream".into(),
        mtime: 0,
        name: "f".into(),
        path: vec![],
        sha256: [0; 32],
        size: u64::from(chunks) << 20,
    });
    let params = FileParams {
        entry_id: entry,
        version_id: version,
        chunk_shift: 20,
        chain: &chain,
        metadata: &meta,
    };
    let vk = Key::generate().unwrap();
    let (header, mut enc) = start(&vk, &params).unwrap();
    let mib = vec![7u8; 1 << 20];
    let t = Instant::now();
    let stored: Vec<Vec<u8>> = (0..chunks)
        .map(|i| enc.encrypt_chunk(&mib, i + 1 == chunks).unwrap())
        .collect();
    rows.push((
        "IDE1 encrypt (1 MiB chunks)",
        f64::from(chunks) / t.elapsed().as_secs_f64(),
        "MiB/s",
    ));
    let want = BlobRef::content(entry, version);
    let dec = open(&Header::parse(&header).unwrap(), &vk, &want).unwrap();
    let t = Instant::now();
    for (i, c) in stored.iter().enumerate() {
        black_box(
            dec.decrypt_chunk(i as u64, c, i + 1 == stored.len())
                .unwrap(),
        );
    }
    rows.push((
        "IDE1 decrypt (1 MiB chunks)",
        f64::from(chunks) / t.elapsed().as_secs_f64(),
        "MiB/s",
    ));

    println!(
        "### irondrive-crypto, native ({})\n",
        std::env::consts::ARCH
    );
    println!("| Operation | Time |\n|---|---|");
    for (what, value, unit) in rows {
        if unit == "ms" {
            println!("| {what} | {value:.3} ms |");
        } else {
            println!("| {what} | {value:.0} {unit} |");
        }
    }
}
