//! The server-side checker over arbitrary blobs and arbitrary splits.
#![no_main]

use irondrive_crypto::check::{BlobChecker, BlobKind, Expected};
use irondrive_crypto::format::header::Header;
use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    if data.is_empty() {
        return;
    }
    let step = usize::from(data[0]).max(1);
    let blob = &data[1..];
    let mut checker = BlobChecker::new();
    let mut ok = true;
    for piece in blob.chunks(step) {
        if checker.update(piece).is_err() {
            ok = false;
            break;
        }
    }
    if !ok {
        return;
    }
    // Expect exactly what the header says, so the checks get past the IDs.
    let (entry, version, meta) = match Header::parse(blob) {
        Ok(h) => (*h.entry_id(), *h.version_id(), h.enc_meta().to_vec()),
        Err(_) => (Default::default(), Default::default(), Vec::new()),
    };
    let expected = Expected {
        entry_id: entry,
        version_id: version,
        kind: BlobKind::Content,
        enc_meta: &meta,
        declared_len: blob.len() as u64,
        content_digest: [0; 32],
    };
    let _ = checker.finish(&expected);
});
