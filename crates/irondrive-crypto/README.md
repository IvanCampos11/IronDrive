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

## Checks

`.github/workflows/crypto.yml` runs rustfmt, clippy (all features, client
only, verify only), the tests in debug and release builds, a check that a
release build with `hazmat` doesn't compile, and `cargo audit` over this
crate's dependencies.

## License

This crate is licensed under either of [Apache License, Version
2.0](LICENSE-APACHE) or [MIT license](LICENSE-MIT), at your option, so that
other clients and tools can read and write IronDrive's encrypted formats.
The rest of IronDrive stays under the AGPL-3.0.

Unless you explicitly state otherwise, any contribution intentionally
submitted for inclusion in this crate, as defined in the Apache-2.0 license,
shall be dual licensed as above, without any additional terms or conditions.
