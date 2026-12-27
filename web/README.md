# IronDrive web app (end-to-end encryption, beta)

The browser client for end-to-end encrypted accounts
([docs/design/e2ee.md](../docs/design/e2ee.md) §12.2). It's served under
`/app/` only while the server runs with `IRONDRIVE_E2EE_DEV=1`. Everything
else keeps using the server-rendered pages.

Plain TypeScript, bundled with esbuild. No framework and no runtime
dependencies: the only code that runs is in `src/` and the WASM build of
`crates/irondrive-crypto-wasm`.

## Layout

| Part | File | Holds |
|---|---|---|
| Page | `src/main.ts`, `src/pages/` | What's on screen. No keys |
| Crypto Worker | `src/workers/crypto.ts` | The account root key and keys, inside WASM |
| Argon2id Worker | `src/workers/argon2.ts` | A password for one derivation, then terminated |

The keys themselves sit in a WASM `Vault` (`crates/irondrive-crypto-wasm/src/vault/`) inside the crypto Worker; its API returns records and signatures, never the account root key or the account keys. Pages: sign in (`#/signin`), setup (`#/setup`), the unlocked home with devices (`#/home`), lock (`#/locked`), pairing a new browser (`#/pair`), approving one (`#/approve`), the recovery key (`#/recover`) and "Check this app" (`#/check`).

`index.html` loads `app.js` and `app.css` with Subresource Integrity, and
`app.js` carries the SHA-384 of the Workers and WASM modules. A `Worker` URL
can't carry an integrity attribute, so the page fetches each worker script
with its hash and starts it from a `blob:` URL of those exact bytes (the
only script URLs the `irondrive` Trusted Types policy accepts). The WASM is
fetched the same way, compiled once and handed to the Workers.

Each build is served at `/app/<build>/`, where `<build>` is the start of the
SHA-256 of its `app-manifest.json`. `/app/` redirects to the current build.

## Build

`web/dist` is committed and compiled into the server by `build.rs`, so the
server builds without Node or a WASM toolchain. CI rebuilds it on every PR
and fails if the result differs from what's committed (the *Web app build
is reproducible* check). To rebuild it:

- Rust 1.100.0 with the `wasm32-unknown-unknown` target (the version CI
  pins; another compiler gives different WASM bytes),
- `wasm-bindgen` 0.2.130 and `wasm-opt` from binaryen 133 on the `PATH`
  (CI checks both downloads against their SHA-256),
- Node 24,

then

```sh
cd web
npm ci             # no install scripts run (.npmrc)
npm run check      # TypeScript
node build.mjs     # cargo + wasm-bindgen + wasm-opt + esbuild → web/dist
```

Or take the `web-dist` artifact of the PR's *Web app build* run and commit
it. The build prints the size of every file.

`web/dist` also has brotli and gzip copies of the bigger files
(`<file>.br`, `<file>.gz`), which the server sends with
`Content-Encoding` to browsers that accept it. They aren't in the
manifest, since browsers check SRI on the decoded bytes. Their bytes
depend on Node's zlib and brotli, so CI checks that they decode to their
files (`node build.mjs --check-encoded`) instead of comparing bytes.

## Try it

```sh
IRONDRIVE_E2EE_DEV=1 cargo run
```

Open `http://localhost:8000/app/`. "Check this app" (`/app/#/check`) shows
the build, the manifest hash and whether every file matches the manifest.

## Tests

`npm test` starts a fresh server per test (`IRONDRIVE_BIN`, default
`target/debug/irondrive`) and drives the app in headless Chromium, Firefox
and WebKit (`BROWSERS=chromium` for one). Any CSP or Trusted Types
violation, console error or page error fails a test.

## Releases

Each release attaches `app-manifest.json` to the GitHub release, puts its
hash in the notes, and signs it with the project's minisign key once that's
set up (`.github/RELEASING.md`). The public key is `app-manifest.pub`
(still a placeholder: no release is signed yet).

`verify.mjs` checks a release without running any of a server's code
(Node 20 or later, nothing to install):

```sh
# The signature over a release's manifest:
node web/verify.mjs --sig app-manifest.json.minisig app-manifest.json
# What a server sends: its build is the signed manifest and every file matches:
node web/verify.mjs --sig app-manifest.json.minisig --url https://drive.example.com
```

"Check this app" in the app does the same comparisons, but it's served by
the server it checks, so it only catches a broken or half-updated server,
not one that hides a change.
