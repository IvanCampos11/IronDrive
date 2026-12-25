# irondrive-crypto

Formats and cryptography for IronDrive end-to-end encryption. The design is
[`docs/design/e2ee.md`](../../docs/design/e2ee.md); section numbers below
refer to it. The browser uses this crate compiled to WASM, the desktop app
links it natively, and the server uses only the keyless parsing and checks.

Nothing in the server uses it yet. E2EE ships in later slices (§19.1).

## Features

| Feature | For | Contents |
|---|---|---|
| `verify` | The server | IDs, encoders, keyless parsing and checks |
| `client` (default) | Browser and desktop | Everything else |
| `hazmat` | Tests and vectors only | Variants with fixed salts, nonces, seeds and encapsulation randomness |

`hazmat` must never be enabled in a client build. An optimised build (no
debug assertions) with `hazmat` stops with a compile error unless RUSTFLAGS
has `--cfg irondrive_hazmat`, which only the release test jobs in CI set.
Normal builds take every random byte from the operating system
(`crypto.getRandomValues` in browsers).

## What's here

| Module | Spec | Contents |
|---|---|---|
| `encode` | §4.9 | 16-byte IDs, the record encoder, every label |
| `keys`, `kdf` | §4.5, §11.3 | 32-byte keys, HKDF subkeys, password KDF v1 (Argon2id 64 MiB, t=3, p=1) |
| `wrap` | §4.6 | 76-byte symmetric wraps bound to kind, child and parent |
| `seal` | §3.2, §4.7 | Seal v2: HPKE base mode, X-Wing (`0x647a`), HKDF-SHA256, AES-256-GCM; seal signatures |
| `sign` | §3.3 | Ed25519 with a `sig_alg` byte |
| `records` | §4.2, §4.8, §7.6, §8.1, §11.2, §11.4, §16.1 | Seal `info` strings and signed records |
| `slots` | §4.1 | Device, password, recovery, contact and organisation slots, slot rows |
| `recovery` | §11.1 | Recovery key v2: the #118 paper format, X-Wing and Ed25519 keys derived from it |
| `codes` | §9, §11.2 | Safety codes, escrow codes, pairing commitment, digits and QR payloads |
| `names` | §6.1, §6.2 | Encrypted names with padding, name MACs |
| `meta` | §6.3 | Canonical metadata JSON and its encryption |

## Rules

- `#![no_std]` with `alloc`, `#![forbid(unsafe_code)]`, and CI builds with
  `-D warnings`.
- Secrets live in types that wipe themselves (`Key`, `Zeroizing`), and
  secret comparisons use `subtle`.
- Crypto dependencies are pinned with `=`. An upgrade is its own PR and has
  to pass every test vector.
- Format freeze: once this crate is merged, a byte change to any format
  needs a new version number and new vectors. Old vectors stay.

## Test vectors

`vectors/` holds JSON vectors for every construction (§19.2), and
`vectors/upstream/` the subsets of upstream vectors we check against:
X-Wing (draft-connolly-cfrg-xwing-kem), MLKEM768-X25519 from the CFRG
concrete hybrid KEMs draft, HPKE with `0x647a` from draft-ietf-hpke-pq, and
RFC 9180 base mode with HKDF-SHA256 and AES-256-GCM. Each upstream file
records its source commit and the SHA-256 of the file it came from.

Our vectors are made by `tools/refimpl.py`, a separate implementation of the
formats in Python written from the design document (X-Wing on `kyber-py`'s
ML-KEM, HPKE, wraps, seals, slots, names, metadata, `IDE1`). Before it
writes anything, it checks itself against the upstream vectors. The Rust
side then has to produce the same bytes, so every vector compares two
implementations, not one implementation with itself.

```sh
cd crates/irondrive-crypto/tools
python3 -m venv /tmp/venv && /tmp/venv/bin/pip install "cryptography>=41" "kyber-py==1.2.0"
/tmp/venv/bin/python gen_vectors.py          # rewrite vectors/*.json
/tmp/venv/bin/python gen_vectors.py --check  # what CI runs
```

Argon2id for the password KDF vectors comes from Node.js 24.7 or later
(`crypto.argon2Sync`).

`negative.json` lists inputs every reader must refuse, each with its
`Error::code()`: a flipped bit in each header field, chunks swapped from
another version, reordered, dropped or added, a missing last chunk, wrong
commitments, a blob of another version, entry or rendition than the one
asked for, sizes other than the declared one, wraps moved to other nodes,
unknown versions, AEADs, flags, KEMs and `sig_alg`s, seals for another
recipient, bad seal signatures, small-order Ed25519 keys and malleable
(`S + L`) signatures, non-zero bytes after `size`, non-canonical metadata,
and more.

The `conformance` module (feature `hazmat`) runs every file. The native
tests call it, and the WASM build runs the same function in browsers.

## Second implementation

`tests/second_impl.rs` opens every seal in `seals.json` with `hpke-rs` 0.8.3
and libcrux's X-Wing (test-only, MPL-2.0), and opens seals it makes. Same
KEM ID, KDF and AEAD, so no byte may differ.

## Fuzzing

`fuzz/` has a `cargo fuzz` target for each parser: header, key chain, chunk
reader (with a real key), the server checker, seals, slot rows, recovery
keys, metadata, names, the encoders, and public keys, signatures, wraps and
UUID text (`public_inputs`). CI seeds them from the vectors
(`tools/fuzz_seeds.py`) and runs each for 60 seconds on every change to the
crate, and for 10 minutes once a week.

```sh
cd crates/irondrive-crypto
python3 tools/fuzz_seeds.py fuzz/corpus
cargo +nightly fuzz run header -- -max_total_time=60
```

## Checks

`.github/workflows/crypto.yml` runs rustfmt, clippy (all features, client
only, verify only), the tests in debug and release builds (property tests,
every vector, the second implementation), a check that a release build with
`hazmat` doesn't compile, `cargo audit` over this crate's dependencies, the
Python reference check and the fuzz targets.

## License

This crate is licensed under either of [Apache License, Version
2.0](LICENSE-APACHE) or [MIT license](LICENSE-MIT), at your option, so that
other clients and tools can read and write IronDrive's encrypted formats.
The rest of IronDrive stays under the AGPL-3.0.

Unless you explicitly state otherwise, any contribution intentionally
submitted for inclusion in this crate, as defined in the Apache-2.0 license,
shall be dual licensed as above, without any additional terms or conditions.
