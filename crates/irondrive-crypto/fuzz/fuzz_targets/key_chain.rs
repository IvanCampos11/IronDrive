//! Key chain records and the chain rules.
#![no_main]

use irondrive_crypto::format::chain::{parse_chain, ChainRecord, CHAIN_RECORD_LEN};
use irondrive_crypto::Id;
use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    if data.len() < 33 {
        return;
    }
    let rendition = data[0] & 1 == 1;
    let entry = Id::from_slice(&data[1..17]).unwrap();
    let version = Id::from_slice(&data[17..33]).unwrap();
    let rest = &data[33..];
    if let Ok(chain) = parse_chain(rest, rendition, &entry, &version) {
        let again: Vec<u8> = chain.iter().flat_map(|r| r.to_bytes()).collect();
        assert_eq!(again, rest);
    }
    for record in rest.chunks(CHAIN_RECORD_LEN) {
        if let Ok(r) = ChainRecord::parse(record) {
            assert_eq!(&r.to_bytes()[..], record);
        }
    }
});
