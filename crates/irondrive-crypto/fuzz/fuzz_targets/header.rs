//! The header parser: the server parses untrusted headers on every commit.
#![no_main]

use irondrive_crypto::format::header::Header;
use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    let _ = Header::header_len(data);
    if let Ok(header) = Header::parse(data) {
        // Whatever parses must round-trip and give a sane layout.
        assert_eq!(&data[..header.len()], header.as_bytes());
        assert_eq!(Header::parse(header.as_bytes()).as_ref(), Ok(&header));
        let layout = header.layout();
        let _ = layout.check_blob_len(data.len() as u64);
        let _ = layout.blob_len(data.len() as u64);
    }
});
