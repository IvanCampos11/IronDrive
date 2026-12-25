# irondrive-crypto-wasm

`wasm-bindgen` bindings of [`irondrive-crypto`](../irondrive-crypto) for
browsers (`docs/design/e2ee.md` §12.2.2). Randomness comes from
`crypto.getRandomValues` (`getrandom`'s `wasm_js` backend).

The bindings are plain functions over byte arrays: seals, signatures, seal
infos, wraps, the password KDF, recovery keys, safety and pairing codes,
names, metadata, and `IDE1` through `FileEncryptor` / `FileDecryptor`.
`FileDecryptor.contentKey()`, `headerHash()` and `chunkNonce()` give what
WebCrypto AES-GCM needs to handle content chunks itself, with the same bytes.
Errors are thrown as `Error`s whose message is the crate's error code.

The browser app (slice 3) keeps keys inside its crypto Worker; these
functions are what that Worker builds on.

## Build

```sh
rustup target add wasm32-unknown-unknown
RUSTFLAGS="-C target-feature=+simd128" \
  cargo build -p irondrive-crypto-wasm --target wasm32-unknown-unknown --profile wasm-release
wasm-bindgen --target web --out-dir crates/irondrive-crypto-wasm/pkg \
  target/wasm32-unknown-unknown/wasm-release/irondrive_crypto_wasm.wasm
```

`wasm-bindgen` (the CLI) must be the same version as the crate, 0.2.130.

## Browser tests

The `selftest` feature compiles in the test vectors and `runVectors()`,
which runs exactly what the native tests run. It's for tests only: it turns
on `irondrive-crypto/hazmat`, so an optimised build with it needs
`RUSTFLAGS="--cfg irondrive_hazmat"` and fails to compile otherwise. CI also
checks that the normal build doesn't export `runVectors`.
`browser-test/` loads that build in headless Chromium, Firefox and WebKit
(Playwright), and checks:

- every vector file, inside WASM (including the 64 MiB Argon2id KDF);
- seal, signature and `IDE1` round trips through the bindings;
- WebCrypto AES-GCM opens every chunk the crate writes and, encrypting the
  same plaintext with the content key, nonce and header hash, produces the
  same bytes, for files of 0, 1, 2^16−1, 2^16, 2^16+1 and 200,000 bytes;
- timings of the main operations.

```sh
# after building pkg-selftest/ with --features selftest
cd crates/irondrive-crypto-wasm/browser-test
npm ci && npx playwright install chromium firefox webkit
node runner.mjs
```

CI (`Crypto WASM` in `.github/workflows/crypto.yml`) runs this and writes
the size and timing tables to the job summary.

## License

Like `irondrive-crypto`, this crate is licensed under either of [Apache
License, Version 2.0](LICENSE-APACHE) or [MIT license](LICENSE-MIT), at your
option. The rest of IronDrive stays under the AGPL-3.0.
