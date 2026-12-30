# End-to-end encryption

Status: design for #44. The questions in §21 are settled, and this is the
spec the implementation follows. Nothing here is implemented yet. It builds
on `docs/design/storage-safety.md`: §5 there lists the requirements this
design has to meet (checked one by one in §20), and §6 there describes the
entries/versions/blobs model used here. The recovery key is the one added in
#118. Work starts once the sync foundations have landed (#97 → #99 → #98 →
#100), and follows the slices in §19.

## 0. Decisions in short

- **Clients.** E2EE works in the browser (the crypto crate compiled to WASM)
  and in a new desktop app that shows the account as a drive (Tauri and
  Rust, with the crate built natively).
  Both read and write the same formats. We recommend the desktop app for the
  strongest protection, because its code doesn't come from the server (§12).
- **Scope.** While E2EE is in beta, it's opt-in per space and per personal
  library. After beta, new personal libraries are E2EE by default (§15.6).
  Existing spaces, tiers and on-disk formats only change if someone converts
  them.
- **Keys.** Each account has a random account root key (ARK), opened by
  *slots*: device, password (on by default), recovery key, trusted contacts
  and, if an admin turns it on, organisation escrow. Every account has an
  Ed25519 signing key and an X25519 + ML-KEM-768 key pair. Below that: a root
  key per space with *epochs* → folder keys → file keys → per-version keys →
  content.
- **Post-quantum from day one.** Every public-key seal uses HPKE (RFC 9180)
  with the X-Wing hybrid KEM (ML-KEM-768 + X25519, HPKE KEM ID `0x647a`).
  That covers space envelopes, group keys, device, recovery, contact and
  organisation slots, and share links. There is no classic-only mode.
  Signatures are Ed25519 and carry an algorithm ID, so ML-DSA can be added
  later. Contents stay AES-256-GCM (§3).
- **One crate.** `irondrive-crypto` implements every format. The server uses
  only its parsing and checks, the desktop app links it natively and the
  browser runs it as WASM. Both clients pass the same test vectors.
- **File format `IDE1`.** A versioned header, then chunked AES-256-GCM in the
  STREAM construction (chunk index and last-chunk flag in the nonce, header
  hash as associated data), key commitment, and fixed-size chunks for random
  access.
- **Names** are encrypted. The server still sees folder structure, sizes and
  timing, and we accept that. Uniqueness inside a folder is enforced through
  a keyed name hash. Size padding can be turned on later without a format
  change (§5.6).
- **Rotation is lazy and can't strand data.** Removing a member starts a new
  epoch, and every write has to use current keys. "Re-encrypt everything" is
  there for suspected leaks (§10).
- **Recovery is chosen at setup.** The recovery key is preselected. A trusted
  contact can recover after a 7–30 day waiting period the user can stop. "No
  recovery" needs an explicit warning. Organisation escrow is in the design,
  but it's built last, off by default, and never enrols anyone silently
  (§11).
- **No server-side search or thumbnails for E2EE.** The uploading client makes
  encrypted thumbnails and previews and uploads them with the file (§16).
  Search moves to clients later.
- **Share links** keep the key in the URL fragment. They can have a password
  the server never sees, an expiry date, and downloads on or off. Revoking a
  link never deletes data (§13).
- **The server keeps working without keys.** Ciphertext hashes serve upload
  checks, #99 fingerprints and the integrity scan. Quota, trash, versions,
  backups and GC are unchanged. `If-Match` conflicts are stored as conflict
  versions.
- **Release.** The §17 contract items go into 1.0 (#45). E2EE ships after 1.0
  as *beta* behind the `e2ee` capability, in semver-minor releases. An outside
  security review happens before it leaves beta.

## 1. Goals and non-goals

Goals:

- In an E2EE space or library, file contents and names can only be read on
  members' devices. The server, its operator, its backups and anyone who
  steals any of them see only ciphertext. That holds today, and also against
  someone who records the data now and has a quantum computer later.
- Losing a device or forgetting a password doesn't lose files while one
  recovery path is left. Anything the server does on its own (purges, GC,
  quota, integrity scan, restore) works without keys and never destroys data
  just because it can't read it.
- The browser and the desktop app are both complete clients for one format.
- Existing data keeps working exactly as it does today.

Not in v1:

- Hiding sizes, folder structure, access patterns or membership. Optional
  size padding comes later (§5.6).
- Protecting browser users from a server that serves malicious JavaScript.
  §12.2.8 explains the limit and the mitigations. The desktop app doesn't have
  this problem.
- Server-side search, server-made thumbnails, WebDAV and server-side zip for
  E2EE (§16).
- Post-quantum signatures. Signatures protect authenticity, not secrecy: a
  quantum computer in the future can't use recorded data to read anything.
  Every signature carries an algorithm ID, so ML-DSA can follow (§3.3).
- Sharing a single file or folder with a user outside a space. The key model
  supports it (seal a folder or file key to them), but it isn't part of v1.
- Native mobile apps. Mobile browsers are supported (§12.2.10), and the crate
  builds for mobile targets.

## 2. Threat model

What the server can see in an E2EE space:

| Item | Visible to the server |
|---|---|
| File contents, file and folder names, space names | No |
| Client-set modification times, MIME types, plaintext hashes | No (encrypted metadata) |
| Folder structure: parent of each entry, file or folder, number of children | Yes |
| Sizes | Yes, to within 16 bytes per chunk plus the header, until padding is on (§5.6) |
| Name length | Rounded up to 32 bytes |
| Whether two names in the same folder are equal (e.g. delete, then re-create) | Yes (§6.2) |
| Whether a version has a thumbnail or preview, and their sizes | Yes, which hints at the file type (§16.1) |
| Upload times, number of versions, which account and device wrote them | Yes |
| Ciphertext hashes | Yes |
| Members, permissions, groups and group names, public keys | Yes |
| Devices (names, last used), and which recovery paths an account has | Yes, but not the secrets |
| Who is whose trusted contact; recovery requests and their state | Yes. The sealed key: no |
| Who downloads what and when, IP addresses | Yes |
| Share links: target entry, expiry, use count, password set or not, downloads allowed or not | Yes. The link secret and password: no |

| Attacker | Can | Can't |
|---|---|---|
| Curious or compromised server (reads DB, blobs, memory, logs) | See the metadata above | Read contents or names |
| Actively malicious server | Delete, withhold, or serve an older version as current (detected for entries a client has seen before, §7.6). Swap a user's public key (caught by safety codes, §9). Serve malicious web JavaScript (§12.2.8) | Forge, swap, reorder or truncate content undetected. Get a key it knows accepted into a space (envelopes and grants are signed, §8) |
| Thief of the database, a backup or the blob store | Offline guessing against password slots (Argon2id, 64 MiB) | Anything against device, recovery, contact or escrow slots (random keys) |
| Someone who records the database, backups or TLS traffic today and has a quantum computer later | Forge Ed25519 signatures at that later time. Read TLS traffic if the proxy didn't use hybrid key exchange (§3.5), which means tokens and the metadata above | Open seals (X-Wing holds as long as ML-KEM-768 does). Open wraps or contents (AES-256) |
| Thief of an unlocked device | Everything that account can read, while it is unlocked | Keep access after "Remove device" (token and slot go). After "Remove and secure my account", it also can't read anything written later (§10.4) |
| Removed member | Keep what they could already read (unavoidable) | Read anything written after removal, even with the server's help |
| Trusted contact | Open the account after the waiting period if the user doesn't reject the request. Skip the wait, but only with the server operator's help (§11.4) | Start a recovery without the user's devices being told, unless the server helps |
| Share link holder | Open the linked item (snapshot or live), nothing else. Save what they view, even with downloads off | Reach the parent folder or other links. Open a password link without the password |

Out of scope: traffic analysis, malware on an unlocked device, denial of
service by the server, rollback of entries a client never saw, and coercion.

## 3. Algorithms

### 3.1 Choices

| Use | Choice | Why |
|---|---|---|
| Content and key wraps | AES-256-GCM | Hardware-fast on every target, in WebCrypto, and already used by the server. Nothing uses random nonces under a long-lived key: content keys exist for one file version and use counter nonces, and each wrap derives a fresh key (§4.6) |
| Subkeys | HKDF-SHA256 | WebCrypto and RustCrypto. Seal v1 and #118 already use it |
| Passwords | Argon2id, 64 MiB, t=3, p=1 (KDF v1, same as the server today) | Memory-hard. Parameters are fixed per KDF version inside the client, so a server can't lower them |
| Public-key sealing | HPKE base mode (RFC 9180): KEM X-Wing (`MLKEM768-X25519`, `0x647a`), KDF HKDF-SHA256 (`0x0001`), AEAD AES-256-GCM (`0x0002`) | Hybrid: a seal stays closed as long as either X25519 or ML-KEM-768 holds (§3.2) |
| Signatures | Ed25519, `sig_alg = 1` | Small and deterministic, in RustCrypto. ML-DSA later (§3.3) |
| Hash | SHA-256 (SHA-512 for safety codes) | Ciphertext fingerprints (#99), commitments, safety codes |
| Key commitment | HMAC-SHA256 of the header under a key derived from the file version key | AES-GCM isn't key-committing. This stops one ciphertext from opening under two keys |

AES-256 keeps 128-bit security against Grover's algorithm, so contents and
wraps need no post-quantum change.

We considered XChaCha20-Poly1305. Its 192-bit nonce makes random nonces safe,
but this design never needs random nonces under a long-lived key, and it
would put WASM on the content hot path in browsers. Every header has an
`aead` ID, so it can be added later.

Existing formats we looked at: **age** has no key hierarchy, can't add a
recipient without rewriting the file, and doesn't bind file IDs.
**Cryptomator** vaults have one password per vault and no multi-user sharing.
**Tink**'s streaming AEAD is the same construction as §5, but has no Rust or
browser implementation. **OpenPGP** (as in Proton Drive) has a large surface
and is heavy in browsers. §5 follows the STREAM design used by age and Tink,
specified here with our own test vectors.

### 3.2 Post-quantum KEM: X-Wing

Seals protect the keys to everything, and anyone who gets a database backup
can keep it for years. So seals get post-quantum protection from the first
release, and there is no X25519-only mode.

**Construction.** X-Wing (draft-connolly-cfrg-xwing-kem) combines ML-KEM-768
(FIPS 203) and X25519. Its shared secret is SHA3-256 over both shared
secrets, the X25519 ciphertext and public key, and a fixed label. It is
IND-CCA secure if either part is. We use it as the KEM inside HPKE base mode
with KEM ID `0x647a`. That's the code point the HPKE post-quantum draft
(draft-ietf-hpke-pq) and the CFRG concrete hybrid KEMs draft use for
`MLKEM768-X25519`, which is X-Wing.

| Item | Size |
|---|---|
| Private key | 32-byte seed, expanded with SHAKE256 into the ML-KEM-768 and X25519 private keys |
| Public key | 1216 bytes: ML-KEM-768 encapsulation key (1184) ‖ X25519 public key (32) |
| Encapsulation (`enc`) | 1120 bytes: ML-KEM-768 ciphertext (1088) ‖ X25519 ephemeral key (32) |
| Shared secret | 32 bytes |

So every account, device and group holds both an X25519 and an ML-KEM-768
key pair, combined as one X-Wing key pair that comes from one seed. A seal of
a 32-byte key is 1175 bytes (§4.7), against about 80 with X25519 alone. A
space with 50 members and 10 epochs stores about 590 KB of envelopes. Large
link snapshots use one seal plus small symmetric wraps (§13.2).

Why X-Wing and not one of these:

- **A combiner of our own** (both shared secrets into HKDF). It would need its
  own security argument and vectors. X-Wing is a fixed, analysed construction
  with published vectors, and it is the concrete ML-KEM-768 + X25519 instance
  of the generic hybrid KEMs the CFRG is standardising.
- **Pure ML-KEM-768** (`0x0041`). No fallback if ML-KEM, or an implementation
  of it, turns out to be weak. We want hybrid.
- **MLKEM768-P256** (`0x0050`). We use Curve25519 everywhere already.
- **X25519Kyber768Draft00** (`0x0030`). Pre-FIPS Kyber, obsolete.
- **Two HPKE seals with the secret split between them.** Twice the code, and a
  format of our own, for no gain.

Details:

- **Seeds.** X-Wing private keys are 32-byte seeds. Keys that come from a
  secret (the recovery key, the organisation escrow key) use a 32-byte HKDF
  output directly as the seed. All other keys use 32 random bytes.
- **Plain X-Wing decapsulation.** The `hpke` crate also offers a variant that
  refuses an all-zero X25519 result. We use the plain one, so the bytes match
  the specification and other implementations. The ML-KEM half covers that
  case anyway.
- **Standards status.** X-Wing and the HPKE post-quantum draft are still
  drafts. Our vectors pin the bytes and record the draft versions (X-Wing
  draft 10, draft-ietf-hpke-pq-04). If the final RFCs change the
  construction, it gets a new KEM ID. We'd then accept both and re-seal over
  time with the rotation tools of §10. Old seals stay readable.
- **No classic-only mode.** In v1, E2EE readers and writers accept only KEM
  `0x647a`. Anything else is `unsupported_kem`. The server's existing seal v1
  (X25519, for server-side `members` spaces) is a separate format that E2EE
  never uses.
- **Speed.** ML-KEM-768 takes tens of microseconds natively. We expect a
  seal or open to stay under a millisecond in WASM on a mid-range phone, so
  sealing a new epoch for 200 members takes well under a second. Slice 1
  measured it (numbers in `crates/irondrive-crypto/README.md`): sealing a
  key takes 0.3–0.5 ms and opening 0.4–0.6 ms in Chromium, Firefox and
  WebKit on a CI runner, and 0.1 ms natively.

### 3.3 Signatures

Ed25519 signs bundles, certificates, envelopes, grants, versions, epoch
records, contact records and renditions. Every signature is stored as
`sig_alg (1) ‖ signature`. `1` = Ed25519. Reserved for later: `2` = ML-DSA-65
(FIPS 204), and `3` = Ed25519 + ML-DSA-65 together, where both must verify.

Quantum risk for signatures is forgery at a future time, not decryption of
recorded data, so they can follow. The path: a new key bundle, carrying a
continuity signature from the Ed25519 key (§4.2), adds an ML-DSA-65 key. From
then on, that account signs with `sig_alg = 3`, and clients require
`sig_alg = 3` for anything from that account's newer bundles. ML-DSA-65
signatures are 3309 bytes and public keys 1952 bytes, which is why they
aren't on every version row in v1.

### 3.4 Crates, WASM and test vectors

`irondrive-crypto` is a new workspace crate (`no_std` with `alloc`,
`#![forbid(unsafe_code)]`). Feature `verify` gives the server what it checks
without keys: header parsing and the commit checks, public keys, signature
checks, record encoders, slot shapes and pairing commitments. Feature
`client` gives everything else, and `strength` adds the password rule
(§11.3) with `zxcvbn`. The crate also holds
the I/O-free protocol logic both clients need: key tree resolution,
freshness re-keying (§4.4), building requests and checking responses. That
way the two clients differ only in UI, storage and networking. The crate and
its WASM bindings are licensed MIT OR Apache-2.0, so other clients and tools
can use the formats; the rest of IronDrive stays AGPL-3.0.

| Purpose | Crate | Notes |
|---|---|---|
| HPKE with X-Wing | `hpke` 0.15.3 (rust-hpke), features `alloc`, `x25519`, `mlkem`, `aes`, `hkdfsha2` | RFC 9180 plus X-Wing (`0x647a`, type `hpke::kem::XWing`), built on RustCrypto `x-wing` 0.1.1 and `ml-kem` 0.3.8. Pure Rust, `no_std`, MIT/Apache-2.0 |
| ML-KEM-768 | `ml-kem` 0.3.8 (RustCrypto) | FIPS 203, used through `x-wing`. Pinned directly so it only changes in its own PR |
| X25519 | `x25519-dalek` 3.0.0 | Already a dependency, used through `x-wing` |
| Ed25519 | `ed25519-dalek` 3.0.0 | Strict verification |
| AES-256-GCM | `aes-gcm` 0.11.1 | The server's own code is on 0.10 until #59 moves it |
| HKDF, HMAC, SHA-2 | `hkdf` 0.13.0, `hmac` 0.13.0, `sha2` 0.11.3 | Same versions as the server |
| Argon2id | `argon2` 0.6.0 | Already a dependency |
| NFC | `unicode-normalization` 0.1.25 | Names (§6.1) and passwords (§4.10) |
| Password strength | `zxcvbn` 3.1.2 | Clients only, behind the crate's `strength` feature (slice 2), so the WASM build only carries the dictionaries once the browser app uses them |
| Constant time, wiping | `subtle` 2.6.1, `zeroize` 1.9.2 | |

- Crypto dependencies are pinned to exact versions (`=`) in this crate. An
  upgrade is its own PR, and it must pass every vector.
- `hpke-rs` 0.8.3 with libcrux ML-KEM (partly formally verified) is the fallback
  if the RustCrypto stack has a problem. It isn't the default because it's
  MPL-2.0 and brings a second crypto stack. The KEM ID and vectors are fixed,
  so swapping implementations changes no bytes. CI also uses it, as a
  test-only dependency, to open our seals with a second, independent
  implementation.
- **WASM.** The crate builds for `wasm32-unknown-unknown` with `simd128`,
  which every supported browser has. Bindings use `wasm-bindgen`, and
  randomness comes from `getrandom`'s `wasm_js` backend
  (`crypto.getRandomValues`). The size target is under 500 KB compressed
  including Argon2id and ML-KEM. Slice 1 measured 175 KiB with brotli
  (227 KiB with gzip) for the bindings with everything in.
- **Test vectors:** the X-Wing draft's vectors, the HPKE vectors for
  `0x647a` from draft-ietf-hpke-pq, RFC 9180 vectors for the key schedule
  (the `hpke` crate's `kat` feature), and our own vectors for every
  construction in this document (§19.2). The native and WASM builds run all
  of them in CI.

### 3.5 Transport

Post-quantum TLS is a deployment concern. Terminate TLS at a reverse proxy
with hybrid key exchange (`X25519MLKEM768`) enabled. Current releases of the
common proxies and TLS libraries negotiate it by default with current
browsers, and the deployment guide lists the minimum versions. E2EE doesn't
depend on it, because keys and contents are protected anyway. TLS still
protects login tokens and the metadata in §2.

## 4. Key hierarchy

```
 device key ───────┐
 password ─────────┤
 recovery key ─────┤ slots
 trusted contact ──┤
 org escrow ───────┘
      └─► account root key (ARK, 32 random bytes)
            ├─► account private keys: X-Wing seed, Ed25519 seed
            ├─► personal library root key (wrapped directly)
            ├─► contact pins (safety codes this user has seen)
            └─► secrets of share links this user created (§13.1)

 account X-Wing public key ─► space envelope (root key, one per epoch)
 group X-Wing public key ───► space envelope for group-owned or group-shared spaces

 space root key, epoch e
   └─► folder key (versions) ─► … ─► file key (versions) ─► version key
                                                              ├─► content
                                                              ├─► metadata
                                                              └─► rendition keys (thumbnails, previews)
```

### 4.1 Account root key and slots

The ARK is generated on the client when E2EE is turned on and never leaves a
client unwrapped. Each way of opening it is a slot:

| Slot | How the ARK is wrapped | Notes |
|---|---|---|
| Device | Seal (§4.7) to the device's X-Wing public key | The device private key never leaves the device |
| Password | AES-256-GCM wrap (§4.6) under a key derived from the password (§11.3) | On by default. Can be turned off |
| Recovery | Seal to the recovery public key (§11.1) | The #118 recovery key |
| Trusted contact | Seal to the contact's account X-Wing public key. The server hands it out only after the waiting period (§11.4) | One slot per contact |
| Organisation | Seal to the organisation's escrow public key | Only on servers where an admin turned it on (§11.5) |

A slot row holds `{slot_id, user_id, kind, ark_version, recipient,
kem_id (empty for password), sealed or wrapped ARK, created_by_device,
signature}`. The account key signs it. The server refuses to delete an
account's last slot (storage-safety rule 5). Deleting the last recovery path
(§11) on purpose, the recovery key for example, needs a new path or the "no
recovery" record (§18) in the same request. When a path goes away on its own
(a removed device, a contact stepping down), the removal still goes through.
The account is flagged, and every client asks for a new path.

### 4.2 Account key bundle

The ARK encrypts the account's X-Wing seed and Ed25519 seed. The public
bundle `{user_id, key_version, sig_alg, sig_pub (32), kem_id, kem_pub (1216),
created_at}` is signed with the Ed25519 key. A new bundle (rotation, §10.4;
adding ML-DSA, §3.3) also carries a *continuity signature* from the previous
signing key, so other users' clients can tell a planned key change from a
suspicious one.

### 4.3 Node keys

Every node (space root, folder, file) has a random 32-byte key with numbered
versions. Each version is wrapped by one version of its parent's key and
records the `(space_id, epoch)` it was created in. The root node's key
versions *are* the space epochs. A file's version keys (one per stored file
version) are wrapped by a version of the file key.

- **Folder keys** let a link (or, later, a user share) give out one folder
  instead of the whole space. A move rewraps one key and re-encrypts one
  name. File contents are never touched.
- **File keys** sit above version keys, so a live link to a file can read
  new versions, and moving a file rewraps one key instead of one per version.
- We considered a flat model, where the space key wraps every file key
  directly. It makes rotation simpler, but it can't share a folder without
  sharing the whole space.

The personal library uses the same tree. Its root key versions are wrapped by
the ARK instead of being sealed in envelopes.

### 4.4 Freshness rule

A node key version is *fresh* when its `(space_id, epoch)` equals the
space's current one. **Every write** (new file, new version, new folder,
rename, move into a folder) must use fresh key versions on the whole path
from the space root to the node it writes. A writer that finds a stale key on
the path first creates new versions, top-down, in the same commit. The server
checks freshness from stored columns without needing keys, and rejects stale
writes with `409 stale_key`. This rule is what makes lazy rotation (§10) and
cross-space moves safe.

### 4.5 Keys derived from a version key (VK)

| Key | Derivation |
|---|---|
| Content key | `HKDF(ikm = VK, salt = nonce_seed, info = "irondrive/v1/content")` |
| Metadata key | `HKDF(ikm = VK, salt = meta_salt, info = "irondrive/v1/meta")` |
| Commitment key | `HKDF(ikm = VK, salt = "", info = "irondrive/v1/commit")` |

`meta_salt` is 16 random bytes at the start of `enc_meta` (§6.3), new each
time metadata is encrypted. Like the nonce seed for the content key, it means
a client that reused a version key by mistake still never encrypts twice
under the same key and nonce.

Each thumbnail or preview gets its own random rendition key, wrapped by VK
(§5.2, §16.1).

### 4.6 Wrap format (symmetric, v1)

`salt (16) ‖ nonce (12) ‖ ciphertext (32) ‖ tag (16)`, 76 bytes.
Key: `HKDF(ikm = parent key, salt, info = "irondrive/v1/wrap")`. Associated
data: `kind ‖ child_id ‖ child_key_version ‖ parent_id ‖ parent_key_version`.
Because the associated data is bound, the server can't move a wrap to
another node or key version.

### 4.7 Seal format (public key, v2)

Every public-key seal in E2EE has the same layout:

```
seal = 02 ‖ kem_id (2) ‖ kdf_id (2) ‖ aead_id (2) ‖ enc (1120) ‖ ciphertext (n + 16)
```

In v1 the IDs are `0x647a`, `0x0001` and `0x0002`. It's HPKE base mode
single-shot `Seal(pk_R, info, aad = "", plaintext)`, where `info` is the
purpose label followed by the binding fields in §4.8. A seal of a 32-byte key
is 1175 bytes. Readers reject an unknown leading version or unknown IDs.

Seals made by a user (envelopes, group keys, link seals) are stored with
`sealer_id`, `sealer_key_version` and a signature by the sealer over
`"irondrive/v1/seal-sig" ‖ info ‖ seal`. Recipients ignore seals not signed
by someone they trust as a member (§8, §9). Otherwise a server could seal a
key it made up to a member's public key, and read everything written under
it afterwards. Slots are signed by the account key instead (§4.1).

The existing seal v1 (server-side, `members` spaces) stays for those spaces.

### 4.8 Seal registry

These are all the seals. Each `info` starts with its label, and every field
after it is encoded as in §4.9.

| Purpose | Recipient key | `info` | Signed by |
|---|---|---|---|
| Space envelope | Member account or group, per epoch | `"irondrive/v1/envelope" ‖ space_id ‖ epoch ‖ recipient_type ‖ recipient_id ‖ recipient_key_version` | The sealing admin or owner |
| Group key | Member account | `"irondrive/v1/group-key" ‖ group_id ‖ group_epoch ‖ user_id ‖ key_version` | Group owner or manager |
| Device slot | Device | `"irondrive/v1/slot/device" ‖ user_id ‖ device_id ‖ ark_version` | Account key |
| Recovery slot | Recovery public key | `"irondrive/v1/slot/recovery" ‖ user_id ‖ recovery_id ‖ ark_version` | Account key |
| Contact slot | Contact's account key | `"irondrive/v1/slot/contact" ‖ user_id ‖ contact_id ‖ contact_key_version ‖ ark_version` | Account key |
| Organisation slot | Escrow public key | `"irondrive/v1/slot/org" ‖ user_id ‖ escrow_key_id ‖ ark_version` | Account key |
| Link seal | Link public key | `"irondrive/v1/link" ‖ link_id ‖ node_id ‖ node_key_version` | The creator, or the member who re-keyed the node |

Approving a device (§11.2), recovering through a contact (§11.4) and
organisation recovery (§11.5) all end by creating a normal device slot. No
session token is sealed in v1, because the server issues tokens over TLS.
If a later flow hands a token from one client to another, it uses this seal
format with a new registry entry.

### 4.9 Encoding of signed and bound data

Signed records and `info`/associated-data strings are byte strings with a
fixed field order. Each starts with its ASCII label. Fixed-size fields (IDs,
keys, versions as big-endian `u32`, epochs as `u64`) are written raw, and
variable-size fields get a `u32` length prefix. The crate has one encoder per
record, and the vectors cover each one, so the browser and the desktop app
produce identical bytes. JSON is used only for encrypted metadata (§6.3).

### 4.10 Encoding details

Settled while building slice 1 (`crates/irondrive-crypto`). The test vectors
pin all of them.

- **`‖` and lengths.** Every `‖` in this document follows §4.9: fixed-size
  fields raw, variable-size fields with a `u32` length. That matters in two
  places: the seal signature (`info` and `seal` are both length-prefixed) and
  the name MAC input (the name is).
- **Absent IDs** are 16 zero bytes (`previous_version_id` and
  `source_version_id` in §7.6). **Timestamps** are Unix seconds as `u64`,
  except `mtime` in metadata, which is Unix milliseconds.
- **Labels of signed records** are prefix-free, so a signature over one
  record can't be read as another. All under `irondrive/v1/`: `seal-sig`,
  `bundle`, `key-continuity`, `account-slot`, `device-cert`, `genesis`,
  `version`, `rendition`, `contact`, `accept-contact`, `recovery-challenge`.
  The hash-input labels (`safety-code`, `escrow-code`, `pairing-commit`,
  `pairing-code`, `pairing-qr`) are prefix-free too, also against the
  signed ones. No key ever signs bytes it didn't encode itself: every
  signature is over one of these records, and a new use gets a new label.
- **Records**, fields in this order after the label:
  - Bundle (§4.2): `user_id ‖ key_version ‖ sig_alg ‖ sig_pub ‖ kem_id ‖
    kem_pub ‖ created_at`. Continuity signature: `user_id ‖ old_key_version
    ‖ new bundle`.
  - Slot row (§4.1): `slot_id ‖ user_id ‖ kind ‖ ark_version ‖ recipient_id
    ‖ recipient_key_version ‖ kem_id ‖ sealed_ark ‖ created_by_device`.
    Kinds: 1 device, 2 password, 3 recovery, 4 contact, 5 organisation. The
    password slot has a zero `recipient_id` and `kem_id` 0.
    `recipient_key_version` is the contact's key version, otherwise 0.
  - Device certificate (§11.2): `user_id ‖ device_id ‖ sig_alg ‖ sig_pub ‖
    kem_id ‖ kem_pub ‖ name ‖ created_at`.
  - Genesis (§8.1): `space_id ‖ owner_type ‖ owner_id ‖ creator_id ‖
    creator_key_version ‖ created_at`. Owner type (and `recipient_type` in
    envelopes): 1 account, 2 group.
  - Contact record and acceptance (§11.4): `user_id ‖ contact_id ‖
    contact_key_version ‖ wait_days ‖ created_at`, and `user_id ‖ contact_id ‖
    accepted_at`.
  - Recovery challenge (§11.1): `user_id ‖ recovery_id ‖ challenge`, where
    `challenge` is 32 random bytes from the server.
  - Epoch records, grants and recovery requests get their encoders in the
    slices that use them.
- **Password KDF v1** (§11.3): the password is normalised to NFC, the salt is
  16 bytes, and from the 64-byte Argon2id output
  `auth_key = HKDF(out[0..32], "", "irondrive/v1/auth-key")` and
  `slot_key = HKDF(out[32..64], "", "irondrive/v1/password-slot")`.
- **Wrap kinds** (§4.6): 1 version key, 2 node key, 3 rendition key, 4 link
  key, 5 snapshot item, 6 password slot, 7 account signing seed, 8 account
  KEM seed. The password slot is a kind 6 wrap of the ARK with child = user
  ID and ARK version, parent = slot ID and KDF version.
- **Private bundle** (§4.2, added in slice 2): `enc_private = wrap(kind 7,
  Ed25519 seed) ‖ wrap(kind 8, X-Wing seed)`, 152 bytes, both under the ARK
  with child = user ID and the bundle's key version, parent = user ID and the
  ARK version. When the ARK changes (§10.4), older bundles' seeds are wrapped
  again under the new ARK, so old envelopes stay readable.
- **Names** (§6.1): `enc_name = salt (16) ‖ nonce (12) ‖ ciphertext ‖ tag`. A
  name is 1 to 255 bytes of NFC UTF-8 without control characters or `/`, and
  isn't `.` or `..`. Padding is zero bytes up to the next multiple of 32, and
  readers refuse more padding than that.
- **Metadata** (§6.3): `enc_meta = salt (16) ‖ ciphertext ‖ tag`, with the
  metadata key from that salt (§4.5). Canonical JSON has the fields in
  alphabetical order and no whitespace, as `serde_json` writes it. Readers encode what they parsed
  again and refuse anything that doesn't come out byte-identical. `sha256` is
  lowercase hex. Rendition metadata has no `size`: a rendition's plaintext is
  all of its chunks.
- **Recovery key v2** (§11.1): the row salt is 16 bytes, and the `user_id` in
  the HKDF info is the 16 raw bytes.
- **Safety codes** (§9): the QR code holds `01 ‖ user_id ‖ h[0 .. 32]`. Escrow
  codes hash `"irondrive/v1/escrow-code" ‖ kem_id ‖ kem_pub`, and their QR
  code holds the escrow key ID instead of a user ID.
- **`IDE1`** (§5): in format version 1 the header has no other fields, so
  `H = 114 + K + M` exactly, and `M` is at least 32 (the metadata salt and
  the tag). A content
  chain has at least two records (the version key, and the file key under
  something), a rendition chain at least three. For a rendition, the
  header's version ID is the version it belongs to, and the rendition ID is
  the child of its first chain record. Metadata associated data always uses
  the header's two IDs. Writers use the shortest layout, `max(1, ⌈p / 2^s⌉)`
  chunks, so a size that's a multiple of `2^s` ends with a full last chunk;
  readers also accept an empty last chunk after full ones.
- **Pairing** (§11.2): `keys = sig_alg ‖ sig_pub ‖ kem_id ‖ kem_pub` of the
  new device. `R` and `N` are 32 random bytes each. The digits hash is
  labelled `irondrive/v1/pairing-code`, so no pairing label is a prefix of
  another. The digits are the big-endian `u32` of the first four hash bytes
  mod 1,000,000 (the bias of the modulo is under 0.03%). The QR code
  holds `01 ‖ pairing_id ‖ SHA-256("irondrive/v1/pairing-qr" ‖ keys)`.

## 5. File format `IDE1`

The server-side formats `ID\x01` (single-shot) and `ID\x02` (STREAM) stay
for server-encrypted spaces. E2EE blobs use a new magic number, so nothing can
confuse the two. Thumbnails and previews use the same format (§16.1).

### 5.1 Header

All integers are big-endian.

| Offset | Size | Field |
|---|---|---|
| 0 | 4 | magic `IDE1` (`49 44 45 31`) |
| 4 | 1 | format version, `1` |
| 5 | 1 | AEAD ID, `1` = AES-256-GCM |
| 6 | 1 | chunk shift `s`, 16 ≤ s ≤ 24 (plaintext chunk = 2^s bytes, default 20 = 1 MiB) |
| 7 | 1 | flags: bit 0 = rendition (§16.1), all other bits 0 (readers reject unknown bits) |
| 8 | 4 | header length `H`, 114 ≤ H ≤ 65,536 |
| 12 | 16 | entry ID |
| 28 | 16 | version ID |
| 44 | 32 | nonce seed (random) |
| 76 | 2 | key chain length `K` |
| 78 | K | key chain (§5.2) |
| 78+K | 4 | metadata length `M`, 32 to 16 KiB |
| 82+K | M | encrypted metadata (§6.3) |
| H−32 | 32 | key commitment: `HMAC-SHA256(commitment key, header[0 .. H−32])` |

Entry and version IDs are random UUIDs chosen by the client before encrypting,
so they can be bound into the blob. The server rejects IDs that already exist.

### 5.2 Key chain

A list of up to 64 records, each 117 bytes:
`kind (1) ‖ child_id (16) ‖ child_key_version (4) ‖ parent_id (16) ‖
parent_key_version (4) ‖ wrap (76)`.

| Kind | Wraps | Under |
|---|---|---|
| 1 | Version key (`child_id` = version ID, key version 0) | A file key version |
| 2 | Node key version | A version of the parent's key |
| 3 | Rendition key (`child_id` = rendition ID, key version 0) | The version key (`parent_id` = version ID, key version 0) |

The records go upwards: each record's parent is the next record's child, and
the last one is wrapped by the space root at some epoch. A content blob starts
with kind 1, a rendition with kind 3 followed by kind 1. The records are
byte-for-byte the same wraps that are stored in the database.

The 64-record limit caps E2EE folder depth at 61 levels below the root, so
that renditions, whose chain is one record longer, always fit.

With the chain, a blob plus the space root key opens the file even if its
database rows are gone (storage-safety §5.3). Later moves and renames don't
make the chain invalid, because key versions are never changed, only added.

### 5.3 Chunks

```
content key = HKDF(VK, salt = nonce_seed, info = "irondrive/v1/content")
chunk i     = plaintext[i·2^s .. (i+1)·2^s)
nonce_i     = u64(i) ‖ 00 00 00 ‖ last_i        (last_i = 01 on the last chunk, else 00)
aad         = SHA-256(header[0 .. H])
stored_i    = AES-256-GCM(content key, nonce_i, chunk i, aad)   (chunk length + 16)
```

For a rendition, the rendition key takes the place of VK.

- Every chunk except the last holds exactly 2^s plaintext bytes. The last
  holds 0 to 2^s and has `last = 01`. An empty file is one empty last chunk.
- File ID and version are bound through the header hash in the associated
  data. Chunk index and last-chunk flag are bound through the nonce. A chunk
  that is moved from another file or version, reordered, dropped or truncated
  fails authentication. A stream that ends without a last chunk, or continues
  after it, is an error.
- Chunk `i` starts at `H + i·(2^s + 16)`, so readers can seek (video, range
  requests) without reading the whole file.
- **No nonce is ever reused.** A version key and nonce seed encrypt exactly one
  plaintext. Copies reuse the blob instead of encrypting again (§7.3).
  Resuming an upload re-encrypts only after checking that the plaintext is
  unchanged. Otherwise it starts over with a new version ID and key (§7.1).

### 5.4 Reading

Parse the header strictly: bounded lengths, and an unknown version, AEAD,
flags or chunk shift → `unsupported_format`. Check that the header names the
blob that was asked for: its entry ID, version ID, and for a rendition the
rendition ID, or the source's IDs for a copy (§7.3). Otherwise a server could
hand out another file's blob, an older version or a thumbnail in its place,
and a key unwrapped from the blob's own chain would open it. Then unwrap the
chain, derive the keys, check the commitment in constant time, decrypt the
metadata, then the chunks. The output is exactly `size` bytes from the metadata (§6.3). Bytes
after that must be zero and are dropped. Fewer bytes than `size` is an error.
Clients write downloads to a temporary file and rename it only after the last
chunk verifies (rule 1, on the client too), so a failed check never leaves a
partly written file that looks complete. §12.2.5 covers what browsers can
and can't do here.

### 5.5 What the server checks without keys

On every commit:

- Magic, version, AEAD, flags and chunk shift are known, `H` is in range, and
  the entry and version IDs match the request.
- The key chain is well formed and equal to the database wraps it refers to.
  For content, the first record wraps this version under a fresh key version
  of this entry's file key (or one created in the same commit). For a
  rendition, the flag is set, the first record is kind 3 with this version as
  its parent and the rendition ID from the request as its child, and the
  second record equals the version's stored wrap.
- The metadata bytes equal the `enc_meta` sent with the commit.
- The server counts the bytes itself. The length `L` equals the size declared
  when the upload started (the upload is cut off once it's passed), and is a
  valid chunk layout: with `r = L − H`, `n = ⌈r / (2^s+16)⌉` and the last
  chunk `r − (n−1)(2^s+16)` between 16 and 2^s+16.
- SHA-256 of the whole blob equals the `Content-Digest` the client sent with
  the commit.

The server can't check that chunks decrypt. A client that uploads garbage
only harms itself, and the version's author signature (§7.6) shows who did
it.

### 5.6 Size padding (later)

Because readers already drop zero bytes after `size` (§5.4), a writer can pad
a file to a size bucket (for example Padmé, at most 12% overhead) without a
format change. The padding is extra zero plaintext in the last chunk, or in
extra chunks, and the true size stays in the encrypted metadata. Older v1
readers handle padded files correctly. Turning padding on becomes a per-space
setting later. It costs quota, and the UI says so.

## 6. Names, folders and metadata

### 6.1 Names

`enc_name` = AES-256-GCM under
`HKDF(parent folder key version, salt (16, random), "irondrive/v1/name")`,
with associated data `entry_id ‖ parent_id ‖ parent_key_version`. Plaintext
is UTF-8 NFC, at most 255 bytes, padded to a multiple of 32 bytes. It's
stored with the key version it was made under. Space names are encrypted the
same way under the root key. Group names stay readable, because groups are
part of the server's account management.

### 6.2 Uniqueness inside a folder

`name_mac = HMAC-SHA256(folder name key, "irondrive/v1/name-mac" ‖ NFC(name))`,
where the folder name key is `HKDF(first key version of the folder,
"irondrive/v1/name-mac")`. The server enforces `UNIQUE(parent_id, name_mac)`
among live entries, so the no-clobber rule from #106 still holds. The name
key doesn't rotate with the folder, so existing MACs stay comparable. The
cost: the server sees when a name repeats inside a folder. A removed member
who kept a folder's first key could, with the server's help, test guesses for
names in that folder. Names stay case-sensitive, as they are on disk today.
§12.3.4 covers case-insensitive local file systems.

### 6.3 Version metadata

Canonical JSON (strict parser, duplicate keys rejected):
`{name, path, size, mtime, mime, sha256}`. `path` is the list of ancestor
names at write time, and `sha256` is the plaintext hash, which sync clients
use to detect unchanged files. Renditions use
`{rendition, width, height, mime}` (§16.1). It's stored as
`enc_meta = salt (16) ‖ ciphertext ‖ tag`: AES-256-GCM under the metadata key
made from a fresh random salt (§4.5), nonce `00…01` (each salt gives a new
key, used once), and associated data
`"irondrive/v1/meta" ‖ entry_id ‖ version_id`. Stored in the header and in
`versions.enc_meta`. A version's metadata never changes.

## 7. Writes, versions and sync (#97–#100)

E2EE spaces are ID-only. Path routes need names, which the server doesn't
have, so they answer `409 e2ee_space`. #97's ID routes are the API.

### 7.1 Upload

1. The client picks a version ID, version key and nonce seed. It makes sure
   every key on the path is fresh (§4.4), and prepares new key versions if any
   are stale.
2. It starts an upload with the declared ciphertext size, which the client
   computes from the plaintext size. Quota is reserved now (`507` when over).
3. It uploads through the existing chunked upload (#110). Transport chunks
   are byte ranges of the ciphertext and independent of crypto chunks. The
   client keeps a running SHA-256 of the ciphertext.
4. Commit, with `Content-Digest` and any renditions (§16.1): the server
   assembles the blob durably (temp file, fsync, rename, folder fsync), runs
   §5.5, and in **one transaction** inserts the new key versions, the version
   row and its renditions. If `If-Match` still matches, it also moves the
   entry's current version.

**Resuming.** An upload session records its version ID, nonce seed,
metadata salt, the version key (wrapped under the file key, or under the device-local key on the
desktop), the local file's identity (size, modification time, file ID where
the OS has one) and the SHA-256 of each transport chunk already sent. To
resume, the client re-reads the file from the start, re-encrypts it to
rebuild the running hash, and checks each re-encrypted transport chunk against
the recorded hash before sending anything new. Any difference means the file
changed. The client then drops the session and starts over with a new version
ID and key, because encrypting different plaintext under the same key and
nonce would break AES-GCM.

A new file is created by its first commit (`enc_name`, `name_mac`, file key
wrap). If the name is taken, the response is `409 name_taken` with the
existing entry's ID. The uploaded blob stays staged for 24 hours, so the
client can commit it as a new version of that entry, or under another name,
without uploading again.

### 7.2 `If-Match` and conflicts

- A version commit on an E2EE entry without `If-Match` gets
  `428 precondition_required`. `If-Match` is mandatory (storage-safety §5.5).
- On a mismatch the upload isn't thrown away. It's stored as a version with
  `state = 'conflict'` (not current), and the response is `412` with the
  current and conflict version IDs. A client crash right after loses
  nothing.
- Conflict versions appear in version history and count toward quota. The
  browser offers "Use this one", "Keep both" (a new entry using the conflict
  blob, §7.3) or "Move to trash". The desktop app always keeps both as a
  conflict copy (§12.3.4).
- Renames, moves and trash also take `If-Match` (#99). They're cheap to
  retry, so a mismatch is a plain `412`.

### 7.3 Copy and restore without uploading again

A copy (or "keep both", or restoring an old version as current) is a new
version row that points at an existing blob. Its version key is wrapped under
the target file key, and its signed record names `source_version_id`.
Readers accept a header whose IDs are the source's when the signed record
says so. Renditions are reused the same way. Blob reference counting is §6 of
storage-safety.

### 7.4 Change feed (#98)

The same feed and cursors. E2EE items carry `id`, `parent_id`, `kind`,
`enc_name` with its key reference, `name_mac`, current version, `deleted_at`,
and never plaintext. New epochs, node key versions, envelopes, slots,
contact requests and link seals also show up in the feed, so clients keep
their key cache current without polling a separate endpoint.

### 7.5 Device tokens (#100)

An E2EE device is a #100 device token plus the device's public keys (X-Wing
and Ed25519), a certificate signed by the account key (§11.2) and a device
slot. Revoking a device deletes the token and the slot in one transaction. A
browser counts as a device only if the user picked "Remember this browser"
(§12.2.3).

### 7.6 Authorship and rollback

Every version row carries a signature by its author's account key over
`"irondrive/v1/version" ‖ entry_id ‖ version_id ‖ previous_version_id ‖
ciphertext SHA-256 ‖ SHA-256(enc_meta) ‖ device_id ‖ source_version_id`.
Clients show "Edited by Alice" as verified, or "unverified" for an unknown
key. Sync clients remember the newest version they saw per entry, and warn if
the server later presents an older one as current without a signed restore.
Read-only members hold the key too, so they could produce valid ciphertext.
The server enforces write permission, and the signatures show who wrote what.

### 7.7 As built in slice 4

- **Tables** (migration 024): `blobs`, `e2ee_libraries`,
  `e2ee_library_keys` (the root key per epoch under the ARK),
  `e2ee_entries`, `e2ee_node_keys`, `e2ee_versions`, `e2ee_uploads`,
  `e2ee_upload_chunks`, `e2ee_keyrings`, and an instance ID in
  `server_config`. Entries name their container (`e2ee_library` now,
  `space` from slice 5), so spaces reuse every table.
- **The library's root key** is a kind 2 chain record with child =
  (library ID, epoch) and parent = (user ID, ARK version), wrapped under
  the ARK. It's a new use of wrap kind 2, not a new byte format. "Secure
  my account" (§10.4) wraps every epoch again under the new ARK in the
  same transaction (`library_keys`); a new epoch on rotation comes with
  slice 5.
- **Blob store.** A `BlobStore` trait (`src/services/blobs`) with a local
  backend under `data/blobs` (temp file, fsync, no-replace link, folder
  fsync; it counts and hashes what it writes itself). S3 (#85) implements
  the same trait. Each store holds a marker with the instance ID, checked
  at startup like #107.
- **Uploads** have their own sessions instead of #110's: transport chunks
  are staged on local disk with the SHA-256 the server computed (returned
  for resuming), the commit assembles them through `BlobChecker` and into
  the store, then runs the database checks in one transaction. The
  current-path rule of §4.4 is enforced from stored columns: a key version
  made under a former parent doesn't count, and `POST …/keys` adds new
  versions after a move.
- **`If-Match`** is required for every write to an existing entry; `*`
  doesn't count. File etags are the current version ID, folder etags a
  revision that changes with anything below them. A mismatching version
  upload is stored as a conflict version (`412` with both IDs).
- **Copies** (restore, "Use this one", "Keep both") name an original
  version as their source; the version row keeps `source_entry_id` and
  `source_version_id`, the IDs the blob header carries, even after the
  source is purged.
- **Not yet:** renditions (slice 9), version retention by count and age
  (#52; until then every version is kept and counts toward quota), and
  `[e2ee] enabled` for admins (still `IRONDRIVE_E2EE_DEV=1`).

## 8. Spaces, members and groups

E2EE spaces work like today's `members` spaces (#103/#104), except that
sealing happens on clients and is signed.

### 8.1 Creating a space

The client makes the epoch 1 root key and a genesis record
`{space_id, owner, created_at, creator_key_version}` signed by the creator,
plus an envelope for the creator (and for the owning group, if any). The
space row gets `encryption_mode = 'e2ee'`.

### 8.2 Adding a member

An admin's client fetches the invitee's public bundle, checks its safety code
state (§9), and seals the current epoch to the invitee's X-Wing key. Unless
"new files only" is picked, it seals all earlier epochs too. Then it sends the
signed grant and the envelopes in one request.

If the invitee hasn't turned on E2EE yet, the grant waits, like today's
pending envelopes with `sealed_key IS NULL`. The admin signs the grant, and
only that admin's devices fill it, or another admin after a prompt ("Bob is
waiting for access to Photos, granted by Alice"). Members' clients never fill
grants on their own. Otherwise the server could make up a grant for a key it
controls and wait for someone to fill it.

### 8.3 Groups

Each group has an X-Wing key pair per group epoch. The group's owner or
managers seal the private seed to each member in signed group-key seals
(§4.8). Spaces owned by or shared with a group seal their root key to the
group key, so adding someone to a group is one seal, whatever the number of
spaces. Removing someone starts a new group epoch and marks every space sealed
to the group as `rotation_pending` (§10.3).

Deleting a group that owns E2EE spaces (#104 moves them to the group owner):
the server refuses until the owner's client has sealed those spaces' epochs
to the owner directly ("Keep access to 3 spaces before deleting this group").

### 8.4 The owner always keeps an envelope

Every epoch of every E2EE space has an envelope for the owner (user or owning
group). The server refuses any change that would leave an epoch without one
(storage-safety §5.7 and rule 5).

## 9. Safety codes and trust on first use

- **Safety code.** `h = SHA-512("irondrive/v1/safety-code" ‖ user_id ‖
  sig_alg ‖ sig_pub ‖ kem_id ‖ kem_pub)`. `kem_pub` is the full X-Wing public
  key, so the code covers both the ML-KEM-768 and the X25519 key, plus the
  Ed25519 key. Changing any of them changes the code. It's shown as 12 groups
  of four digits, where group `i` is the big-endian `u32` of `h[4i .. 4i+4]`
  mod 10,000, plus a QR code holding the user ID and `h[0 .. 32]`. Two people
  compare codes in person or over a call, or one scans the other's QR code.
- **Pins.** The first time a client seals to someone, it pins their code. Pins
  are stored encrypted under the ARK, so all of a user's devices share them.
  States shown next to a name: *Verified* (compared), *Known*, *New*,
  *Changed*.
- **Changed.** A new bundle with a continuity signature from the old key shows
  a notice ("Alice has new keys") and is accepted. Without one (an account
  that started over, §11.6), the client won't seal to that person until the
  user has compared codes and confirmed.
- **Escrow keys** (§11.5) get a code the same way, over `kem_id ‖ kem_pub`.
- **Limit.** On a small server, most colleagues show as *New* the first time.
  So a server that adds a fake account with a made-up key is only caught if
  people compare codes. The UI suggests comparing codes when a space is first
  shared and when a trusted contact is added.

## 10. Rotation and removal

### 10.1 New epoch (lazy rotation)

A client makes a new random root key (epoch e+1), a signed epoch record, and
envelopes for every remaining member and the owner, and commits it all at
once. From then on, the freshness rule (§4.4) makes each write re-key its
path before writing. Nothing is re-encrypted or deleted, and old epochs stay
readable for old data. When a re-keyed node is the target of a live link, the
same commit adds a seal of the new key version to the link's public key
(§13.3). That doesn't need the link secret.

### 10.2 Atomic, and never stranding data

- Every key change is one request and one transaction, with a
  compare-and-swap on the expected epoch, slot or key version (`409` on
  mismatch).
- The client opens every wrap and seal it made before sending them, as #118
  does.
- Inside the transaction the server checks that each epoch still has an owner
  envelope, that each account keeps at least one slot, and that every key
  version referenced by a wrap, version, entry, rendition or link still
  exists.
- Big batches ("Re-encrypt everything", §10.5; converting a space, §15) are
  staged under a session ID. Nothing is visible until a final commit checks
  the batch is complete and switches it in one transaction. An abandoned
  session expires after 7 days and leaves everything as it was.
- Key versions are deleted only by GC, after nothing references them, with
  the same grace period as blobs.

### 10.3 Removing a member

One transaction removes the grant and the member's envelopes and marks the
space `rotation_pending`. The removing admin's client starts the new epoch
right away, in the same dialog. If it couldn't (tab closed), any current
member's client finishes it the next time it opens the space. Until then the
server refuses writes with `409 rotation_pending`, so nothing new is written
under keys the removed member knows.

Links are bearer secrets and don't end with membership. The dialog lists the
links the removed member created, with live links checked for revoking, and
snapshot links unchecked (they only show what the member could already read).
Members can't copy each other's links (§13.1), so other links weren't exposed.

### 10.4 Removing a device

- **Remove device** (lost, but probably wiped): delete its slot, token and
  certificate.
- **Remove and secure my account** (stolen): also make a new ARK and a new key
  bundle with a continuity signature. The new ARK is sealed to every
  remaining device, recovery, contact and organisation slot without needing
  their secrets, because these are all public-key seals. The password slot
  asks for the password in the same flow. Every space the user can read is
  marked `rotation_pending`.
- As built in slice 2 (`POST /api/v1/e2ee/account/rotate`): every older
  bundle's seeds are wrapped again under the new ARK in the same request, so
  anything sealed to older account keys stays readable, and the server
  refuses the rotation unless every device and recovery slot that stays gets
  a new seal. That set is checked again inside the transaction, after the
  compare-and-swap, and every other change to slots (adding or replacing the
  recovery key, the password slot, approving a device) starts its
  transaction with a compare-and-swap on the ARK version, so nothing that
  lands during a rotation is dropped or stored for the old ARK. There are
  no E2EE spaces before slice 5, so nothing is marked `rotation_pending`
  yet.

**Re-authentication (after slice 2):** removing a *different* device that
holds a slot (`DELETE /api/v1/devices/<id>`, "Sign out everywhere else", and
the same in Settings) needs the login password (the auth key for
client-login accounts, which works whether or not the password slot is on)
or the recovery key's signature over a fresh challenge from `POST
/api/v1/e2ee/reauth`. Otherwise a stolen device that's still signed in could
remove every other device and its slot. Those challenges have their own
table, so one is never accepted by the recovery sign-in, and each is made
for one action (removing one device, or signing out everywhere else) and
used up by the first attempt. Proving another
device instead (a signature by that device's key) needs a new signed record,
so it waits for a format change; the password covers every account until
then. A device signing itself out needs nothing.

### 10.5 Re-encrypt everything

For a suspected key leak, in space settings (and in account settings for the
personal library). Each file is re-encrypted on a client as a new version
under fresh keys, resumable per file, and names are rewritten under fresh
folder keys. The desktop app runs it in the background. In a browser the tab
has to stay open, and it picks up where it stopped. Old versions stay until
version retention ends, because deleting them early would break rule 2. Until
then the leaked keys still open them, and the UI offers "Delete old versions
now" as an explicit choice.

## 11. Devices and recovery

Every account needs a recovery path, or an explicit "no recovery", before
setup finishes (§18). Recovery paths are the recovery key, an active trusted
contact, a second device and, where enabled, the organisation. A second
device means a desktop app on another computer. A remembered browser doesn't
count, because browsers can clear their storage. A password is not a
recovery path, because forgetting it is one of the things recovery is for.

### 11.1 The recovery key (from #118)

The same key as #118: 28 random bytes plus a 2-byte checksum, shown as 48
Crockford base32 characters in 12 groups. It has the same forgiving parser,
the same "shown once, type part of it back" page, and the same
`recovery_keys` table (`owner_type = 'e2ee_account'`, `version = 2`). What's
different for E2EE accounts:

- It's generated on the client and never sent to the server.
- The row stores public keys instead of a symmetric wrap.
  `HKDF(secret, salt = row salt, info = "irondrive/recovery/v2/kem" ‖ user_id)`
  gives a 32-byte X-Wing seed, and `…/v2/ed25519` gives an Ed25519 seed. The
  row keeps both public keys (two additive nullable columns: `public_key`,
  1216 bytes, and `signing_public_key`), and the recovery slot (§4.8) in
  `wrapped_key`.
- 224 random bits leave about 112 bits against a quantum search, which is
  enough.
- "Check my recovery key" derives the public keys and compares them. Nothing
  is decrypted on the server.
- When the ARK changes (§10.4), any device can seal the new one to the
  recovery public key without anyone typing in the paper key.

A #118 key made before E2EE can't carry over, because the server generated
and displayed it. Turning on E2EE issues a new one. The old row keeps working
for the server-side tier until the personal library is converted.

**Recovering.** Signed out, the user enters a username and recovery key. The
client signs the server's 32-byte challenge with the recovery Ed25519 key, as
the record `"irondrive/v1/recovery-challenge" ‖ user_id ‖ recovery_id ‖
challenge` (§4.10) and never the bare challenge, and the server
checks it against the stored public key (rate-limited as in #118). The client
then opens the ARK through the recovery slot and sends a new password slot
and login verifier. In one transaction the server stores them, signs out
every session and token as #118 does, and records a security notice. With
two-factor login (#49) on, recovery asks for it too. If that's lost as well,
an admin can turn 2FA off after checking who the person is. That restores
sign-in, never file access.

### 11.2 Adding a device

1. The new device signs in (password, plus 2FA if on) and gets a *pending*
   #100 token. That token can finish approval and nothing else.
2. Pairing uses a commit–reveal step, so a server in the middle gets one
   one-in-a-million guess per attempt. The new device posts
   `SHA-256("irondrive/v1/pairing-commit" ‖ device public keys ‖ R)`. An
   approving client posts a random `N`.
   The new device then reveals its keys and `R`. Both screens show 6 digits
   taken from `SHA-256("irondrive/v1/pairing-code" ‖ keys ‖ R ‖ N)`.
   **QR instead of digits:** the new device's screen also shows a QR code with
   the pairing ID and `SHA-256("irondrive/v1/pairing-qr" ‖ keys)`. An
   approving device with a camera scans it and checks the revealed keys
   against it, which needs no digits and gives the server no guess at all.
3. On the approving side (another device, or a browser session unlocked with
   the password), the user confirms "Approve *Desktop on Windows*?". That
   client seals the ARK to the new device and signs a certificate
   `{user_id, device_id, public keys, name, created_at}`. One commit stores
   the slot and certificate and upgrades the token.
4. Without another device: the recovery key, or the password if the password
   slot is on, opens the ARK on the new device, which then makes its own slot
   and certificate.

Every new device triggers a security notice on all the others.

**As built in slice 3 (browser):** a browser whose account can't open files
with the password (the password slot is off) signs in again as a pending
device and shows the six digits and a QR code. The QR code is a link,
`/app/#/approve?d=<device>&p=<payload>` (the §11.2 payload in base64url):
a phone's camera app opens it in the phone's browser, which unlocks and
checks the revealed keys against it, so there's no camera code in the app.
The approving side sees a "New sign-in" banner on its home page, sends the
nonce, checks the reveal against the commitment and shows the digits
before Approve; "Not me" removes the pending device. An approved browser is
remembered if that was ticked at sign-in; otherwise it signs itself out
when the tab goes (`pagehide`, best effort).

**As built in slice 2:** a pending token is accepted only by the pairing
routes and expires after a day. Each step is a compare-and-swap on the
pairing's state: one nonce per commitment, and only the client that sent the
nonce can approve, after a reveal that matched the commitment. A new
commitment replaces the device's earlier pairing, at most 10 attempts per
device and 20 per account per 15 minutes. The certificate names the device as it was called at
approval; renaming it later doesn't change the certificate. Step 4 is the
same approve call made by the device itself, which needs no pairing because
the certificate and slot can only be signed with the account key. A device
has a kind, `app` (the desktop app) or `browser` (§12.2.3); the desktop app
counts as a recovery path while the account has another slot besides it, so
that losing either one leaves the other. Removing a device by any route
(removing it, signing out with it, signing out everywhere, recovery, an
admin password reset) deletes its slot in the same transaction, and is
refused with `409 last_slot` if no slot would be left.

### 11.3 Login and password

- E2EE accounts log in with a key derived on the client. `POST
  /api/v1/auth/prelogin {username}` returns the KDF version and salt. For
  unknown usernames it returns a stable made-up salt,
  `HMAC(server secret, username)`, so usernames don't leak. The client
  computes Argon2id into 64 bytes. The first half, through HKDF, is the
  *auth key*. It's sent to the server, which stores an Argon2id hash of it
  like a password hash. The second half derives the password-slot key, which
  never leaves the client.
- **The password slot is on by default.** When a password is set or changed,
  both clients require at least 10 characters and a `zxcvbn` score of at
  least 3 (from the crate, so the browser and the desktop app agree). The
  server never sees the password, so it can't check this. A modified client
  that skips the check only weakens its own account.
- **Turning it off:** Settings → "Open my files only with my devices, recovery
  key or contacts". This needs at least one device slot and a recovery path
  (or the recorded "no recovery"). It deletes the password slot in one
  transaction, which removes offline guessing against file keys from a stolen
  database. The password still signs you in, but opening files in a new
  browser then needs device approval. Turning it back on asks for the password
  on an unlocked device and creates a new slot.
- The old login form returns `e2ee_client_required` for these accounts.
- A password change sends a new verifier and a new password slot in one
  compare-and-swap transaction.
- Two-password mode (today's `password_mode = 'separate'`): the login
  password stays server-side as now, and only the encryption password goes
  through the client.
- SSO accounts (#54) have no password. They use devices, the recovery key and
  contacts, or a separate encryption password.
- **As built in slice 2:** prelogin answers every name that doesn't use the
  client-derived login (unknown names, accounts without E2EE, two-password
  E2EE accounts) with the made-up salt, so the answers all look alike. The
  auth key (base64) is the account's password as far as the server is
  concerned: it's what login checks, and what clients send wherever the API
  asks for the login password. The old login form answers
  `e2ee_client_required` before it could tell a right password from a wrong
  one, so it shows that an account uses E2EE; prelogin doesn't. The
  client-derived login can't be chosen while the account's server-side keys
  are wrapped by the login password (a password tier in single-password
  mode), because the server would never see that password again. An admin
  password reset, or a recovery with an older #118 key, sets a plain login
  password, so the account moves to two-password mode: sign-in comes back,
  and the password slot still opens only with the old password.

### 11.4 Trusted contacts

A user can name other accounts on the same server as recovery contacts. A
contact can get the user back in after a waiting period, and the user can
stop it at any time during that period.

**Setting up a contact:**

1. The user picks a contact who has E2EE turned on, and a waiting period of
   7 to 30 days (default 14). The client fetches the contact's bundle and
   checks the safety-code state (§9). *Changed* blocks. *New* suggests
   comparing codes first.
2. The client seals the ARK to the contact's X-Wing key (contact slot, §4.8),
   and signs a contact record `{user_id, contact_id, contact_key_version,
   wait_days, created_at}` with the account key. The slot is stored as
   `invited`.
3. The contact gets an invitation ("Alice asked you to be a recovery contact"), with a short explanation of what it means. Accepting signs
   `{user_id, contact_id, accepted_at}` with the contact's key, and the slot
   becomes `active`. Only active contacts count as a recovery path. A contact
   can decline, or step down later. Either deletes the slot, and the user is
   told.
4. When the user's ARK changes (§10.4), a device re-seals it to each active
   contact without involving them. When a contact's key changes with a
   continuity signature, the user's client re-seals automatically. Without
   one, the slot becomes `stale` and the user is asked to compare codes again.

Each contact holds a complete slot, and any one of them can start a recovery.
Splitting the key so that, say, two of three contacts must agree is possible
later (Shamir shares sealed to each contact). It isn't in v1.

**Recovering:**

1. The user, having lost their password and devices, gets in touch with the
   contact outside IronDrive (a call, or in person).
2. The contact's client starts the request ("Help Alice get back in"), signed
   with the contact's key. Only a contact can start the clock.
3. The server notifies the user at once on every device and session, by email
   if #80 is set up, and again halfway through and 24 hours before the end:
   "Bob asked to recover your account. Access opens on 5 January. If you didn't
   ask for this, reject it." Rejecting it is signed by any of the user's
   devices or unlocked sessions.
4. Meanwhile the user, on a new device, chooses "Recover with a trusted
   contact", enters their username and picks the contact. The device creates
   its keys and a pending device record tied to the request, and starts the
   commit–reveal pairing of §11.2.
5. When the waiting period ends without a rejection, the request is `ready`.
   The user and the contact compare the 6 digits (or the contact scans the QR
   code). The contact's client fetches the contact slot (the server releases
   it only in `ready`), opens the ARK, seals it to the user's new device as a
   normal device slot, and signs the device certificate with the user's
   account key. The server checks that signature against the user's bundle,
   stores the slot and certificate, and gives the new device a full token. The
   contact's client then wipes the ARK from memory.
6. The new device sets a new password slot and login verifier, signed by the
   account key. The server signs out every other session and token, as the
   recovery key flow does, and records a security notice. With 2FA (#49) on,
   the new device also needs it. The app then suggests "Secure my account"
   (§10.4) and a new recovery key.

The contact's app only offers "approve Alice's new device". It never shows the
user's files. But for a moment the contact's client holds the user's ARK, and
a modified client could keep it. That's what trusting a contact means, and
the setup screen says so.

**Server state for a request:**

```
            contact: request (signed)
  (none) ───────────────────────────► requested ──── waiting period over ───► ready
                                        │    │                               │   │
                 user: reject (signed) ◄┘    └► contact: cancel              │   └─ unused 7 days ─► lapsed
                        │                           │                        │
                        ▼                           ▼                 contact: complete
                     rejected                   cancelled            (slot + certificate)
                                                                             ▼
                                                                         completed
```

- `ready_at = requested_at + wait_days`, where `wait_days` comes from the
  user's signed contact record. The server refuses records outside 7–30.
- Only one open request per user and contact. After a rejection, that contact
  can't start another for 7 days. The reject dialog also offers to remove the
  contact.
- Removing a contact, or a contact stepping down, cancels any open request in
  the same transaction. A shorter waiting period only applies to requests
  started after the change.
- The pending device can attach in `requested` or `ready`. The slot is
  released only in `ready`, and every release goes in the audit log (#81).
- The clock follows storage-safety §3.7. If the server clock jumped or went
  backwards, requests don't advance.
- After a database restore, every open request starts its waiting period
  again, and the user is notified again.
- Every state change goes in the audit log and the user's security log, which
  all their devices show.

**Abuse cases:**

| Case | What happens |
|---|---|
| A contact, or someone using their account, starts a recovery the user didn't want | The user is told at once and twice more, and can reject from any device. Nothing is released before `ready_at` |
| The user is away for longer than the waiting period | The contact gets in. That's the trade-off, and it's why the user picks 7–30 days |
| Contact and server operator work together | The server can release the slot early and hold back notifications. The waiting period is enforced by the server, not by cryptography. The setup screen says so, and warns when the chosen contact is an admin of this server |
| Malicious server on its own | Can't open the slot, because that needs the contact's private key. Can't add a fake contact, because the user's clients show contacts from signed records and flag unknown ones |
| Server swaps the contact's key at setup | Safety-code check at setup (§9). *Changed* blocks |
| Someone pretends to be the user to the contact | The contact has to compare the pairing digits with the user over a channel they trust. The request screen tells them to call the user. The real user is still notified and can reject |
| Request spam | One open request per contact, a 7-day block after a rejection, and #87 rate limits |
| Contact deletes their account or loses their keys | The slot becomes useless. The user is told, and asked to choose another path if it was their only one |
| Contact keeps the ARK after helping | Possible with a modified client. Their slot gives them that power anyway. Removing the contact, then "Secure my account", ends it for anything written later |

### 11.5 Organisation recovery (escrow)

Off by default, separate from everything above, and the last slice to be
built (§19).

- An admin turns it on by entering an escrow public key made offline with
  `irondrive escrow keygen`. That command makes an X-Wing key pair from 32
  random bytes, and prints the seed as a recovery-key-style code to keep
  offline (printed, in a password manager or in an HSM). The private key
  never touches the server.
- Before a user turns on E2EE, the setup screen says "Your organisation can
  recover your files" and shows the escrow key's safety code. Clients pin it,
  and warn if it changes.
- With the user's consent, the client seals the ARK to the escrow key
  (organisation slot, §4.8), and the audit log records it. The setup screen
  offers it as one of the recovery choices. It is never added without the
  user's consent.
- To recover, the user's new device registers as pending. The admin runs
  `irondrive escrow recover` on their own machine with the escrow seed. It
  opens the slot and approves the device the same way as §11.2 step 3. The
  server records an audit entry, and the user gets a security notice.
- Whoever has the escrow seed can read every enrolled user's files. The setup
  screen says so.
- Turning it on later never enrols existing accounts silently. They're asked,
  and they can say no.

### 11.6 Losing everything

When no slot can be opened, the account can start over with a new ARK and new
keys and no continuity signature, so others see *Changed*. Nothing old is
deleted. The old slots stay, so finding the recovery key later still works
through "Recover old files". The old personal E2EE data stays stored, listed
as "Locked files (from before …)", counts toward quota, and is only deleted
if the user deletes it explicitly. Members of shared spaces re-add the user
after comparing safety codes. An admin password reset restores sign-in only.

## 12. Clients: browser and desktop

### 12.1 What both clients share

- **The crate.** `irondrive-crypto` (§3.4) does all cryptography and the
  I/O-free protocol logic. The browser runs it as WASM and the desktop app
  links it natively, so key handling, formats and request building are the
  same code.
- **One format.** Either client opens anything the other wrote. The same
  vectors run in both builds, and CI runs cross-client tests (§12.4).
- **UI components.** Today's pages are server-rendered with htmx. E2EE needs a
  client-rendered UI, because names are decrypted on the client. It's built
  with Svelte 5 and TypeScript in this repository (`web/`). The browser app
  uses all of it. The desktop app reuses the dialogs (sharing, members, safety
  codes, devices, recovery, contacts, links, conflicts), pinned to the same
  IronDrive release as the crate.
- **Capabilities.** Both read `GET /api/v1/capabilities` (§17). A client
  that finds a newer `e2ee.version`, or formats it doesn't know, opens spaces
  read-only and says "Update the app to edit here". It never writes data that
  newer clients might misread.

### 12.2 Browser client

#### 12.2.1 Layout

The E2EE app is served under `/app/` as static files embedded in the server
binary, at immutable versioned paths (`/app/<version>/…`). Server-encrypted
spaces keep the htmx pages.

| Part | Holds | Does |
|---|---|---|
| Page (main thread) | Decrypted names and metadata for what's on screen. No keys | UI, inserting names as text only |
| Crypto Worker (dedicated Worker, WASM) | The ARK, account keys and the node-key cache | Unlocking, listing and decrypting names, building commits, sealing, signing. Its message API never returns the ARK, account keys or space keys |
| Upload Workers (one per active upload) | One version key and its rendition keys | Streaming encryption, transport chunks, resuming |
| Service Worker | One content key per active download, in memory only | Streaming decrypted downloads and media ranges |
| Argon2id Worker | The password, for the duration of one derivation | Argon2id. It's terminated afterwards so its 64 MiB are given back |

Upload and download Workers only ever get the keys for one file version.

#### 12.2.2 WASM and WebCrypto

- WASM does everything except bulk AES-GCM: X-Wing and HPKE (WebCrypto has
  no ML-KEM), Ed25519, Argon2id, HKDF, header and key-chain building and
  parsing, and name and metadata encryption.
- Content chunks use WebCrypto AES-GCM by default, because it's
  hardware-accelerated in every current browser, and WASM AES isn't. The
  content key is derived in WASM, imported as a non-extractable `CryptoKey`,
  and its bytes are wiped from WASM memory. With `iv = nonce_i`,
  `additionalData = aad` and a 128-bit tag, the output is byte-for-byte what
  the crate produces. The browser CI job checks this against the vectors.
- WASM AES-GCM is the fallback if a WebCrypto call fails. It's slower but
  gives the same bytes.

#### 12.2.3 Key storage: session or "Remember this browser"

- **Session** (the default, and the only choice on a computer marked as
  shared): the ARK and keys live only in the crypto Worker's memory. Closing or
  reloading the tab locks it, and opening again asks for the password (or
  device approval if the password slot is off). Idle lock defaults to 30
  minutes.
- **Remember this browser:** the browser becomes a device (§7.5, §11.2). Its
  device seeds (X-Wing and Ed25519, 64 bytes) are stored in IndexedDB,
  encrypted with AES-GCM under a non-extractable AES-256 `CryptoKey`, which is
  also stored in IndexedDB. On load, the crypto Worker unwraps the seeds,
  opens the device slot, and the app is unlocked.
- **What non-extractable buys.** No script can read or export the key, and
  it isn't in browser sync. It isn't protected on disk, though: Chromium and
  Firefox keep a `CryptoKey`'s bytes in their IndexedDB files like any other
  value (only Safari wraps them with a key from the system keychain). So
  anyone who can read the browser profile (a disk without encryption, a
  backup, malware running as the user) can unwrap the seeds and open the
  device slot. A remembered browser is as safe as its disk, and the
  "Remember this browser" text says so. Code running in the origin can also
  use the key, and once the seeds are unwrapped into WASM (ML-KEM isn't in
  WebCrypto), such code could copy them. In a browser the device key is only
  as safe as the code the origin serves (§12.2.8).
- The app calls `navigator.storage.persist()`. If the browser clears storage
  anyway (Safari can clear a site's storage after seven days without a visit),
  the browser stops being a device and needs approval again. Nothing is lost,
  because other slots remain. The device list shows such entries as "not seen
  since …", for removal.
- "Lock" clears keys from memory. "Sign out" also deletes the device record,
  its slot and its IndexedDB data.
- **As built in slice 3:** Lock terminates the crypto Worker (the Argon2id
  Worker is already gone after each derivation), which drops its whole WASM
  memory. The idle lock measures 30 minutes without input on the wall
  clock, checked every 10 seconds and when the tab comes back, so a laptop
  that slept or a background tab whose timers were slowed still locks. On a
  remembered browser, Lock only clears memory: unlocking again opens the
  stored device without a password.

#### 12.2.4 Streaming, resumable uploads

- `File.stream()` feeds an upload Worker, which encrypts 1 MiB crypto chunks
  with WebCrypto, keeps a running SHA-256 of the ciphertext in WASM, and sends
  transport chunks through #110 with retries and backoff. By default 3 uploads
  run in parallel. Going offline pauses them.
- Renditions (§16.1) are made in the same Worker before the commit.
- Upload sessions are kept in IndexedDB as in §7.1, with the version key
  wrapped under the file key. So resuming after a reload needs the app
  unlocked first.
- After a reload, the browser has lost the `File`. In Chromium, a file handle
  saved through the File System Access API is reused. Elsewhere the user picks
  the file again. In both cases the §7.1 check (identity, and re-encrypted
  chunks matching the recorded hashes) runs before anything new is sent.
- Folder uploads use `webkitdirectory`/drag and drop, and they create folder
  entries top-down before their files.
- **As built in slice 4:** the upload Worker encrypts and hands each
  transport chunk to the page, which sends it (retries with backoff, paused
  while offline or by the user) and waits before asking for the next, so a
  Worker holds one transport chunk and a crypto chunk. Sessions live in
  IndexedDB (`irondrive-uploads`): the header, the version key wrapped
  under the file key, a new file's key record and encrypted name, and the
  file's size and modification time. The file's name and SHA-256 are not
  stored on their own: they are read from the header's encrypted metadata
  once the app is unlocked. No key, name or plaintext hash is stored in the
  clear. After a reload the user picks the file again (no
  saved File System Access handles yet, in Chromium either); a different
  size, time or SHA-256 drops the session and starts a new version with a
  new key before anything is encrypted, and otherwise every re-encrypted
  transport chunk the server has is compared with its SHA-256 before the
  rest is sent. Lock stops every upload; the sessions stay.
- **Read-back after every commit (slice 4).** An upload only counts once the
  client has downloaded what the server stored, opened its header in the
  vault (IDs, key commitment, metadata), decrypted every chunk and compared
  the plaintext's SHA-256 and size with the picked file, and the
  ciphertext's SHA-256 with the commit's digest. That catches an
  encryption bug or a storage fault before the user relies on the file. If
  it doesn't match, the version doesn't stay current: a new file goes to
  the trash, a new version gives way to the one before it (restored as a
  copy) and is set aside, a conflict version is set aside; nothing is
  deleted. If the check can't run (offline), the app says so and keeps the
  version. Renditions (slice 9) and folder uploads aren't in yet.

#### 12.2.5 Streaming downloads through a Service Worker

- The page asks the crypto Worker for the version's content key, and hands it,
  with a one-time download ID, to the Service Worker over a `MessageChannel`.
  It then navigates to `/app/dl/<download_id>/<name>`. The Service Worker
  answers that request itself. It fetches the ciphertext with `Range`,
  decrypts and verifies chunk by chunk, and streams a `Response` with
  `Content-Disposition: attachment`. Memory stays flat whatever the size.
- **Verification limit.** A streamed browser download reaches the disk before
  the last chunk is verified. If a chunk fails, the Service Worker errors the
  stream, and the browser marks the download as failed under its partial name.
  It never completes it. Where the File System Access API exists, the app
  writes through `createWritable()`, which only replaces the target file on
  `close()`. That gives the same temp-then-rename behaviour as the desktop app.
- **Media.** `<video>`/`<audio>` point at a Service Worker URL. It maps the
  requested plaintext range to crypto chunks (§5.3 offsets) and decrypts only
  those.
- **Folders.** Zip streams in the Service Worker. Store-only zip (no
  compression), entry by entry, without buffering whole files.
  As built in slice 4: the page walks the folder (names come from the
  crypto Worker), opens each file's current version in the vault (header
  IDs and key commitment) and hands the Service Worker that download's
  content keys, one per file, for that download only. The zip has UTF-8
  names, data descriptors with the CRC after each file, ZIP64 fields where a
  size or offset needs them, and a known length. Name parts that can't be
  unpacked safely are replaced with `_`: empty, `.`, `..` and parts
  Windows trims to them (`.. `, `...`); slashes, back slashes and control
  characters inside a part become `_` too. Up to 50,000 entries,
  and only with a Service Worker (no Blob fallback).
- The browser can stop a Service Worker at any time. Keys are never persisted
  there, so a stopped download fails and the page offers "Retry".
- Without Service Workers (some private-browsing modes): files up to 256 MiB
  (64 MiB on phones) are decrypted into a `Blob`. Larger files ask for a
  normal window or the desktop app.
- **As built in slice 4:** the Service Worker is `/app/<build>/sw.js`,
  scoped to its build, and answers `/app/<build>/dl/<id>/<name>`. It's
  registered by URL (a Service Worker can't start from a `blob:` URL), after
  the page fetched `sw.js` with its SRI hash; the `irondrive` Trusted Types
  policy accepts exactly that URL. Content keys are imported as
  non-extractable `CryptoKey`s and only kept in memory: unused downloads
  expire after 10 minutes, Lock makes it forget all of them, and a worker
  the browser stopped asks the page that started the download, which opens
  the version in the vault again. One `bytes=` range is served as `206`
  (`416` when it can't be satisfied), anything else as the whole file.
  Every response has `nosniff` and `Content-Security-Policy: default-src
  'none'; sandbox`, so it never runs as a document. Audio and video play
  inline from the same URLs, with the type taken from the file name's
  extension (an allowlist), never from the file. The no-Service-Worker
  fallback decrypts in a Worker. `createWritable()` isn't used yet: it needs
  a save dialog for every download, so a failed stream is the browser's
  failed download.

#### 12.2.6 Strict CSP, SRI and headers

For `/app/` and the share-link page:

```
Content-Security-Policy: default-src 'none'; script-src 'self' 'wasm-unsafe-eval';
  worker-src 'self'; connect-src 'self'; img-src 'self' blob:; media-src 'self' blob:;
  style-src 'self'; font-src 'self'; frame-src blob:; frame-ancestors 'none';
  base-uri 'none'; form-action 'self'; require-trusted-types-for 'script';
  trusted-types irondrive
Cross-Origin-Opener-Policy: same-origin
Cross-Origin-Resource-Policy: same-origin
Referrer-Policy: no-referrer
X-Content-Type-Options: nosniff
```

- No inline script or style, no `eval`, and no third-party origins. The rest
  of the site keeps `script-src 'self'` without inline script, because an XSS
  hole anywhere on the origin can reach the keys.
- Every script, stylesheet and the WASM module is loaded with Subresource
  Integrity (`integrity="sha384-…"`). The WASM is fetched with `integrity` and
  then compiled. So `index.html` for each version is the root of trust: it
  lists the hashes of everything else.
- `Cache-Control: immutable` on versioned files. `index.html` is `no-cache`,
  so a fixed release reaches people promptly.
- **As built in slice 3:** `worker-src` also allows `blob:`. A `Worker` URL
  can't carry an `integrity` attribute, so the page fetches each worker
  script with its SHA-384 (listed in `app.js`, which `index.html` loads with
  SRI) and starts the Worker from a `blob:` URL of exactly those bytes. The
  `irondrive` Trusted Types policy only turns those blob URLs into script
  URLs, so no other code in the page can start a Worker. The WASM modules
  are fetched with `integrity`, compiled once in the page and posted to the
  Workers as modules. A build lives at `/app/<build>/`, where `<build>` is
  the first 16 hex digits of the SHA-256 of its `app-manifest.json`; `/app/`
  redirects there, and so does any other build's path. Text files and the
  WASM modules go out compressed (brotli or gzip copies made at build time,
  `Content-Encoding` and `Vary: Accept-Encoding`); SRI is checked on the
  decoded bytes, so the copies aren't in the manifest.
- **As built in slice 4:** the app frames only one document of its own,
  `/app/<build>/preview.html`, so `frame-src 'self'` (not `blob:`). Every
  `/app/` response keeps `frame-ancestors 'none'` (and `X-Frame-Options:
  DENY`) except that document, which has its own policy:

  ```
  Content-Security-Policy: default-src 'none'; style-src 'self'; img-src blob:;
    frame-src blob:; frame-ancestors 'self'; base-uri 'none'; form-action 'none';
    require-trusted-types-for 'script'; trusted-types 'none'
  X-Frame-Options: SAMEORIGIN
  ```

  A preview's `blob:` document inherits the CSP of the document that made
  its URL and started its frame (§12.2.7), and WebKit applies an inherited
  `frame-ancestors` to it. Inheriting the app's `'none'`, every preview was
  refused; inheriting the preview document's `'self'`, it loads, while the
  app shell still can't be framed by anything, the app included.

#### 12.2.7 Untrusted content

Decrypted content never runs in the app's origin. Previews open in an
`<iframe sandbox>` without `allow-scripts` or `allow-same-origin` (so it has
an opaque origin), fed from a `blob:` URL. HTML and SVG are always downloads,
and so are PDFs, which show their client-made page previews instead (§16.1).
Names and metadata go into the page as text only, which Trusted Types
enforce.

**As built in slice 4:** the iframe has `sandbox=""` (no `allow-` token at
all: no scripts, forms, popups or navigation, and an opaque origin) and a
`blob:` URL whose type the app picks from the file name's extension out of
an allowlist: PNG, JPEG, GIF, WebP, AVIF and BMP images (up to 50 MiB), and
plain-text formats as `text/plain; charset=utf-8` (up to 2 MiB). The file's
own MIME type is never used. The content is decrypted in a Worker into the
Blob. The sandboxed frame sits in the app's preview document
(`preview.html`, no script, §12.2.6): the app frames that document, makes
the `blob:` URL with its `URL.createObjectURL` and adds the sandboxed frame
to it, so the content's document inherits that document's CSP and never
the app's. HTML, SVG, XML and
PDF only download. A PDF viewer needs script: Chromium doesn't load its
viewer in a sandboxed frame, and Firefox's viewer runs the PDF's own
scripts. So PDFs stay downloads until clients make page previews (§16.1).

#### 12.2.8 The server serves the code

**The risk.** A malicious or compromised server can serve modified JavaScript
to a chosen user at a chosen time. That code could take their keys and files.
Nothing in today's browsers prevents this. It also applies to the share-link
page. A Service Worker can't pin the code either, because browsers re-fetch
the worker script from the server.

**What we do:**

1. **Reproducible, versioned builds.** CI builds `web/` reproducibly. Each
   release publishes an `app-manifest.json` (version, then path → SHA-384 for
   every file under `/app/<version>/`), signed with the project's release key
   (Ed25519, minisign format, the same kind of key Tauri's updater uses). The
   public key is in the repository and the README. The release notes include
   the manifest hash.
2. **Embedded, not from a CDN.** The files are compiled into the server
   binary. Changing them means running a different binary. That doesn't stop a
   malicious operator, but it rules out a tampered CDN or a stray file in a
   web root.
3. **"Check this app" page.** It shows the app version and the hash of the
   manifest the page loaded with, and links to the published one, so anyone
   can compare.
4. **Verifier extension (later).** An optional browser extension that has the
   release public key. It checks every file under `/app/` against the signed
   manifest for that version, and blocks the page on a mismatch. That's
   similar to the code-verification extensions some web messengers offer.
   It's not in v1.
5. **The desktop app** takes its code from a signed installer and signed
   updates, never from the server (§12.3).
6. **Plain words in the UI.** The setup screen and the security settings say:
   "In a browser you're trusting this server's code. For the strongest
   protection use the desktop app."

**As built in slice 3:** the app (`web/`) is plain TypeScript bundled with
esbuild rather than Svelte, to keep the code that handles keys small and
without runtime dependencies; the desktop app can still share its
TypeScript modules. `web/dist` is committed and compiled into the binary by
`build.rs`, and CI rebuilds it with a pinned Rust (1.100.0, paths remapped)
and fails if any byte differs, so anyone can reproduce the published
manifest. Releases attach `app-manifest.json`, put its SHA-384 in the
notes, and sign it with minisign once the project key is configured
(`.github/RELEASING.md`). The release job checks the signature with the
public key committed as `web/app-manifest.pub` and stops if it doesn't
match. `web/verify.mjs` (Node, no packages) checks a signature, and checks
a running server against a release: its build path is the hash of its
manifest, the manifest is the signed one, and every file matches. It's the
command-line form of the verifier extension in point 4, and runs none of
the server's code. "Check this app" is `/app/#/check`. It also checks that
the build path, the manifest and the Worker and WASM hashes inside the
running `app.js` agree, but it says plainly that it's served by the server
it checks, so it can only catch a broken server, not a hostile one.

#### 12.2.9 Memory

- Uploads hold at most 3 crypto chunks plus one transport chunk each.
  Downloads hold at most 2 chunks. Zip holds one chunk per open entry.
- Argon2id needs 64 MiB once per unlock, in its own Worker, which is
  terminated afterwards (WASM memory can't shrink).
- Node keys are 32 bytes each. The key cache for a large space is a few MB.
- The in-memory name index (§16.2, later) is capped at 200,000 entries per
  space. Bigger spaces search by folder.
- Nothing ever buffers a whole file, except the no-Service-Worker fallback
  with its size limits (§12.2.5).

#### 12.2.10 Mobile browsers

- Current Safari on iOS, and Chrome and Firefox on Android, are supported.
- Argon2id with KDF v1 parameters takes about 1–3 seconds on a mid-range phone.
  Slice 1 measured 0.2–0.3 s in desktop browsers on a CI runner; phones still
  need measuring on real devices. The parameters stay fixed, so phones can't
  lower them. The app shows progress.
- Mobile browsers pause background tabs, so uploads pause too, and resume when
  the tab is back (§12.2.4). There's no background upload in a browser.
- iOS may kill a tab under memory pressure. In session mode the keys are gone,
  and the user unlocks again.
- Phones are good approving devices: they show the 6 digits and can scan the
  QR code of a new desktop app (§11.2).

#### 12.2.11 Requirements

WASM with SIMD, Web Workers, Service Workers, Streams, WebCrypto AES-GCM and
IndexedDB. Browsers without them can't open E2EE spaces, and see a short
explanation. Server-encrypted spaces work as before.

### 12.3 Desktop app

#### 12.3.1 Stack and repository

A new cross-platform app: Tauri 2 with a Rust backend and a Svelte 5 +
TypeScript UI, the same stack we use for another desktop client. It shows the
account as a drive (§12.3.4) on Windows, macOS and Linux (NSIS and `.msi`,
`.dmg`, AppImage, `.deb`, `.rpm`). It lives in its own repository,
[irondrive-desktop](https://github.com/IvanCampos11/irondrive-desktop), whose
`docs/design.md` is the detailed design. That repository has the same
`dev`/`main` and semver-label release flow as this one, and it depends on
`irondrive-crypto` as a git dependency pinned to an IronDrive release tag.
The drive also shows server-encrypted spaces, because #97–#100 apply to every
space. In those spaces, nothing is decrypted locally.

#### 12.3.2 Crypto and the webview

- The crate runs natively in the Rust backend, using hardware AES. All keys
  stay in the backend. The webview gets decrypted names and metadata, never
  keys.
- The webview loads only bundled assets, under a strict CSP set in
  `tauri.conf.json`. It never loads pages from the IronDrive server. Links
  open in the system browser.
- Tauri capabilities allow only the commands the UI needs. File system access
  goes through the backend.

#### 12.3.3 Key storage

- Device seeds are stored in the OS key store through the `keyring` crate:
  macOS Keychain (`WhenUnlockedThisDeviceOnly`), Windows Credential Manager
  (DPAPI, user scope), and Linux Secret Service. If no Secret Service is
  running (headless or minimal desktops), the user can choose a 0600 file in
  the config folder after a warning, or unlock with the password at each start.
- The Secure Enclave and TPMs can't hold X-Wing keys. Wrapping the seeds under
  a hardware-bound key is a later option.
- The local database (SQLite, WAL, `synchronous=FULL`) holds the change-feed
  cursor, the entry tree, the cache state and the journal of pending
  operations. Node keys in it are wrapped under a device-local key that lives
  in the key store.
- **Plaintext on disk.** On Windows and macOS the OS keeps the drive's files
  on the normal disk, so cached or pinned files of E2EE spaces, and their
  names, are plaintext there like any other file. On Linux the drive's cache
  holds the server's `IDE1` ciphertext and decrypts on read, and names can
  stay in memory ("Encrypt the cache"). The app checks for disk encryption
  (FileVault, BitLocker, LUKS where it can tell) and recommends turning it
  on. It can also free up cached E2EE files whenever it locks, and removes
  everything on sign-out.

#### 12.3.4 Drive

The app shows the account as a drive, the model of on-demand cloud drives
such as Seafile's SeaDrive: the whole tree appears at once, files download
when something opens them, saves upload in the background, a size-limited
cache keeps recently used files, and files or folders can be pinned to stay
available offline. Each OS uses its own on-demand file API: Cloud Files on
Windows, File Provider on macOS, FUSE on Linux. One Rust core makes every
decision about downloads, uploads and the cache. The desktop repository's
`docs/design.md` has the details. What matters for E2EE and for the server:

- **Tree:** read the change feed from the start (#98) and build the local
  tree keyed by entry ID (#97). The drive lists from that tree, so nothing
  has to download first, whatever the size of the library.
- **Remote to local:** follow the change feed, and apply renames, moves and
  deletes by entry ID. A new version marks the cached copy stale. Pinned
  files fetch it right away, others when they're next opened. A remote
  delete removes the placeholder (the server's trash keeps the file), unless
  there's an unuploaded local edit, which is kept (§12.3.5).
- **Downloads on demand:** an E2EE file's header is fetched and checked once
  per version, and then only the crypto chunks that cover the requested range
  (§5.3), so large files and video seeking don't wait for the whole file.
  Only authenticated chunks ever reach an app. Complete cached copies are
  written to a temp file and renamed into place after verification.
- **Local to remote:** the OS layer reports saves (a close after a write on
  Windows, `modifyItem` on macOS, the last writer closing on Linux). After a
  short quiet period the upload starts from a stable copy of the file, with
  `If-Match` set to the last version this device saw (#99). The plaintext
  SHA-256 compared with the metadata `sha256` (§6.3) skips files that haven't
  really changed.
- **Conflicts, never overwrites.** On `412`, the server has already kept the
  upload as a conflict version (§7.2). The app keeps the server's current
  version under the original name, shows the local edit as
  `name (conflict, <device>, <YYYY-MM-DD HH.MM>).ext` next to it, and commits
  that as a new entry from the conflict blob (§7.3), so other devices see it
  too. A remote change never replaces a local edit that isn't uploaded yet.
  Unsynced local changes are never overwritten or deleted.
- **Cache:** a size limit with least-recently-used eviction. It never evicts
  pinned files, files with changes that aren't uploaded yet, or open files.
  Evicting only frees the local copy, and never touches the server.
- **Mass deletions pause.** Deleting more than 500 items, or more than 20% of
  a space when that's at least 50 items, in one go pauses and asks first, in
  either direction. A missing drive folder, mount point, cache or local
  database pauses the drive. It's never read as "everything was deleted"
  (storage-safety rule 4).
- **Local file systems.** Names that can't exist locally (case-only
  differences on case-insensitive volumes, characters or reserved names
  Windows refuses, over-long paths) get a visible suffix locally and a notice.
  The server name doesn't change. Symlinks aren't followed. They're skipped
  with a notice.
- **Device tokens (#100).** The app is a device with its own token. If the
  device is removed elsewhere, the drive stops and the app says so. Edits
  that weren't uploaded are kept and can be saved to a folder, and "Remove the
  drive from this computer" is a separate choice.

#### 12.3.5 Offline queue

Every local change goes into a durable journal in the local database before
the OS is told it's done. Offline, that journal is the queue. Each item has
its entry ID, its base version (for `If-Match`), the file's identity (size,
modification time, file ID) and its plaintext hash. Cached and pinned files
keep opening while offline. On reconnect, items replay in order. Uploads
resume at transport-chunk level with the §7.1 check, and conflicts become
conflict copies as above. Renames and moves queue the same way and are
applied by entry ID. A queued change whose entry was deleted on the server
is uploaded as a new entry in the same folder, so nothing is lost.

#### 12.3.6 Large files

Everything streams with constant memory, in both directions. Opening a large
file fetches the ranges an app reads plus read-ahead, not the whole file.
Transport chunks upload in parallel (4 by default). Uploads resume at
transport-chunk level (§7.1), and partial downloads keep the chunks they
already verified. No size limit beyond the server's.

#### 12.3.7 Pinning and the fallback folder

Any file or folder can be pinned to stay available offline (the app's
"Always available offline", Explorer's "Always keep on this device", Finder's
"Keep Downloaded" where macOS has it). Pinned items download in the
background, stay current, and are never evicted. Pinning a folder covers
files added to it later.

Where an OS drive API can't be used (a folder that isn't on NTFS, no signed
extension on macOS, no FUSE on Linux), the app can fall back to a plain local
folder in which everything chosen is pinned. That's the sync-folder model,
with selective sync, built on the same core.

#### 12.3.8 Signed auto-update

- `tauri-plugin-updater` with minisign-signed update bundles. The signing key
  lives only in CI secrets. On top of that comes OS code signing: Authenticode
  on Windows, and a Developer ID with notarisation on macOS, which the File
  Provider extension needs before macOS will load it. Linux packages ship
  with signed checksums.
- The update manifest comes from the project's releases, never from the
  IronDrive server, so a malicious server can't push desktop code. The updater
  only accepts newer versions. There's a stable channel and a pre-release
  channel.

#### 12.3.9 Pairing

1. First run: server address, username, password, then 2FA if it's on.
2. If the password slot is on, that opens the ARK directly, and the app makes
   its own device slot.
3. Otherwise "Approve this computer" shows 6 digits and a QR code. Every other
   device and unlocked browser session shows "New sign-in: Desktop on Windows.
   Approve?" with the same digits, and a phone can scan the QR code instead.
4. "Use recovery key instead", or "Recover with a trusted contact", are below.
5. Then: where the drive appears (a folder in Explorer's sidebar on Windows,
   under Locations in Finder on macOS, a mount point on Linux) and the cache
   size. If the account has no recovery path yet, the app asks for one first.

#### 12.3.10 Also in the app

A tray icon with sync status, plus notifications for security notices (new
device, contact request, removed device). Autostart. Creating share links.
Pending device approvals. Showing your safety code and QR code. "Check my
backup" (§14). It also runs "Re-encrypt everything" and conversion in the
background, which suits large spaces better than a browser tab.

### 12.4 Feature matrix and interoperability

| Feature | Browser | Desktop app |
|---|---|---|
| Browse, upload, download E2EE files | Yes | Yes (in the drive) |
| Drive with on-demand files, pinning for offline use, offline queue | No | Yes |
| Large files | Streamed through the Service Worker | Ranges fetched on demand, resumable both ways |
| Resumable uploads | Yes. After a reload, re-pick the file unless a saved handle exists | Yes |
| Key storage | Memory (session) or IndexedDB under a non-extractable key | OS key store |
| Where the code comes from | The server (§12.2.8) | Signed installer and updates |
| Password unlock | Yes | Yes |
| Approve another device | Yes, when unlocked | Yes |
| Get approved: 6 digits and QR code | Yes | Yes |
| Scan a QR code | Phones and laptops with a camera | No |
| Recovery key: set up, check, recover | Yes | Yes |
| Trusted contacts: set up, request, help, reject | Yes | Yes |
| Members, groups, safety codes | Yes | Yes |
| Share links: create, change, revoke | Yes | Yes |
| Share links: open | Yes (link page) | Opens the link page in the browser |
| Re-encrypt everything, conversion | Yes, with the tab open (resumable) | Yes, in the background |
| Make thumbnails and previews | Images; PDF pages and video posters later | Images; PDF pages and video posters later |
| Search | Names in memory (later) | Local index (later) |
| Organisation recovery | No (offline CLI tool, §11.5) | No (same) |

**Interoperability:**

- Both clients get every format from the same crate version, and the vectors
  (§19.2) run in the native build, in the WASM build in headless Chromium,
  Firefox and WebKit, and in the desktop repository's CI.
- Cross-client CI: data encrypted natively is decrypted in a headless browser,
  and the other way round, for every vector and for random files around chunk
  boundaries.
- An end-to-end job in the desktop repository starts a server of the pinned
  release. The desktop app uploads, renames, shares, makes a link and creates a
  conflict, and the browser app checks every result. Then the same in reverse.
- The format freeze (§19.2) applies to both clients. A client that sees a newer
  format version opens the space read-only (§12.1).

## 13. Share links (#46)

### 13.1 URL and keys

- URL: `https://host/s/<link_id>#<S>`. The link ID is 16 random bytes and the
  secret `S` is 32 random bytes, both base64url. `S` sits after `#`, which
  browsers never send.
- Each link has a random 32-byte **link key** `LK`, used as an X-Wing seed
  (§3.2). The server stores the link's public key. Everything the link can
  open is sealed to that key (§13.2).
- `LK` is stored on the server wrapped (§4.6, kind 4, with the link ID as
  child and parent) under a key-encryption key:
  - Without a password: `KEK = HKDF(ikm = S, salt = link_id, info =
    "irondrive/v1/link/kek")`.
  - With a password: `P = Argon2id(password, salt = link_salt)` (KDF v1), and
    `KEK = HKDF(ikm = S ‖ P, salt = link_id, info = "irondrive/v1/link/kek")`.
- Access token: `AT = HKDF(ikm = S ‖ P, salt = link_id, info =
  "irondrive/v1/link/access")`, where `P` is empty without a password. The
  server stores `SHA-256(AT)` and checks it on every request. It never sees
  `S`, `P`, `LK` or the password.
- Opening a link: `GET /api/v1/links/<id>/params` returns the KDF version, the
  salt and whether there is a password (rate-limited). The client computes
  `P` and `AT`, gets the wrapped `LK` and the seals with `AT`, unwraps `LK`,
  and opens the seals.
- The creator keeps `{link_id, S, LK}` encrypted under their ARK, so they can
  copy the link again and change its settings. Other members see that the
  link exists (target, creator, settings, use count), and admins can revoke
  it, but nobody else can copy it.
- Adding, changing or removing the password is one request from the creator:
  a new salt, a new `LK` wrap and a new `AT` hash. The URL stays the same and
  nothing is re-sealed.
- Guessing a link password needs the URL, plus either the database (offline,
  with Argon2id per guess) or the server (online, rate-limited by #87).

### 13.2 What a link opens

- **Live link** (file or folder): a seal (§4.8) of the target node's current
  key version to the link's public key. Descendants open through the normal
  wraps. New versions and new children are visible. The server serves only
  the target's subtree.
- **Snapshot link:** a random snapshot key, sealed to the link's public key.
  Under it are wraps (§4.6, kind 5) of each included version key, and of the
  folder key versions needed to read the names. The server records the
  included `(entry, version)` pairs and serves only those, so later changes
  aren't visible. One seal plus 76 bytes per file keeps big folder snapshots
  small.
- Links point at entry IDs (#97), so moves and renames keep them working.
  Trashing the target or an ancestor suspends the link. Restoring re-enables
  it.

### 13.3 Rotation and removed members

When a member re-keys a node that is the target of a live link (§10.1), the
same commit adds a seal of the new key version to the link's public key. That
takes the link's public key, not its secret. The server refuses a commit that
re-keys a live link's target without that seal (`409 link_seal_missing`), so
live links never break silently. A removed member never had other people's
link secrets (§13.1), and the links they created are handled in §10.3.

### 13.4 Settings

- **Password** (optional): §13.1. The page asks for it before fetching
  anything. #87 limits failed attempts per link and per address. After 100
  failures in a day the link locks, and the creator is told and can unlock it.
- **Expiry** (optional date). After it, the server refuses the access token,
  and a sweep deletes the link's seals, wraps and token hash (§13.5). It's
  enforced by the server, so a server that ignored it would still only serve
  ciphertext to someone who already has the URL.
- **Downloads** (on by default). When off:
  - the page has no download or zip buttons, and the server refuses the
    download route and zip for that token;
  - images with a preview rendition (§16.1) show the preview, and the server
    doesn't serve the original at all;
  - PDFs show only their page previews;
  - video and audio stream to the player on the page;
  - other types say "Not available while downloads are off".

  The dialog says it plainly: "Turning off downloads removes the download
  button. People can still save what they see." Anything shown in a browser
  can be saved by a determined recipient.

### 13.5 Revoking never deletes data

Revoking a link, or its expiry, deletes the link's seals, wraps, salt and
token hash, plus the creator's stored copy of `S`. The link row stays as a
tombstone for the audit log. File data and keys are never touched.

### 13.6 The link page

The page at `/s/<id>` is served by the server, with the CSP of §12.2.6. It
reads the fragment and removes it from the address bar
(`history.replaceState`). It derives keys in a Worker (Argon2id in its own
Worker for passwords), fetches ciphertext with `Authorization: IronDrive-Link
<AT>`, and streams plaintext through the Service Worker (§12.2.5). Folder
links decrypt the listing the same way. The §12.2.8 caveat applies, and a
link is only as private as wherever the URL gets pasted. Desktop-app users
open links in their browser.

Links in server-encrypted spaces work as #46 already plans. Nothing here
changes them.

## 14. Data safety without keys

| Feature | E2EE spaces |
|---|---|
| Upload check | `Content-Digest` SHA-256 and the header checks of §5.5 |
| #99 fingerprint | Ciphertext SHA-256. The etag is the version ID |
| Quota | Ciphertext bytes, including renditions, reserved from the declared size at upload start |
| Trash | `deleted_at` as today, and purge after retention. Restoring into a folder with the same name gives `409`, and the client renames |
| Versions (#52) | Retention by count and age on the server. Restore = new version reusing the blob (§7.3) |
| Conflicts (#99) | Stored as conflict versions, never discarded (§7.2). The desktop app also keeps conflict copies (§12.3.4) |
| Thumbnails and previews | `IDE1` blobs tied to their version. Same hashes, quota, GC and backups (§16.1) |
| Integrity scan | Rehash blobs against stored hashes. Reports, never deletes (rule 6) |
| GC | storage-safety §6 unchanged. Key versions follow the same rules (§10.2) |
| Backup verify (storage-safety §3.4) | Ciphertext hashes, header parse, key chain rows present. "Check my backup" in a client decrypts a sample |
| Older database restored over newer blobs | Newer blobs are reported, never deleted. Their headers carry the key chain and metadata, so a client with the space keys can attach them again ("Files found in storage") |
| Trusted-contact requests after a restore | Every open request starts its waiting period again (§11.4) |
| Admin | Sees sizes and members, can move a space to the trash (grace period), can't read |

**Keyring objects.** Whenever epochs, envelopes, slots, contact records or
public bundles change, the server writes an immutable `keyring/<owner>/<seq>`
object to the blob store. It's a copy of those rows and contains no secrets.
Old ones are released through GC. With them, a blob store whose database is
entirely lost, plus a user's recovery key or device, is enough to get files
back.

As built in slice 4: the object is JSON (`"format": "irondrive-keyring"`,
`version` 1) with the account row (login mode, KDF version and salt, ARK
and key versions), every bundle with its `enc_private`, the slots, device
certificates, the recovery key's salt and public keys, and the library's
root key records. Requests that change key rows refresh it, and a sweep
every 15 minutes writes any that are behind; nothing is written when the
rows didn't change. The newest 10 are kept, and each new one adds a `keys`
item to the account's change feed. The integrity scan (admin
`blob_store` scan, and the background scan) rehashes every blob, and lists
objects the database doesn't know and leftovers of interrupted writes
without deleting them.

**A restorable backup contains:**

- the database: accounts, public bundles, slots, recovery rows, contacts,
  devices (public keys and certificates), spaces, epochs, envelopes, group
  keys, entries (encrypted names, name MACs), versions (wraps, metadata,
  hashes, signatures), renditions, node keys and links;
- the blob store: file blobs, renditions and keyring objects, copied after
  the database (blobs never change and are deleted only a grace period
  after nothing uses them, so a later copy has everything the database
  refers to; `irondrive backup --with-files` checks it).

No backup contains passwords, recovery keys, device private keys, link
secrets or plaintext. That's by design. After a restore, people open their
files with their password, recovery key, contact, or any device whose slot is
in the restored database. Devices added after the backup need approval again.

## 15. Migration and defaults

### 15.1 Prerequisite

E2EE spaces use the entries/versions/blobs model of storage-safety §6 from the
start. Existing spaces keep the path layout until #45 migrates them. Shipping
E2EE changes no existing data.

### 15.2 Turning on E2EE for an account

This creates the account's keys and slots, and runs the setup of §18. In
single-password mode it switches login to the client-derived key (§11.3). The
personal library and spaces stay as they are.

### 15.3 New E2EE spaces and libraries

From then on, the account can create new E2EE spaces and an E2EE personal
library.

### 15.4 Converting an existing space or library

This implements storage-safety §5.10. If #45's layout migration hasn't
reached this space yet, conversion moves that one space to the blob layout
first. That step is
opt-in per space, like the rest of the conversion.

1. The space enters `converting`. New uploads are E2EE right away.
2. A client walks the tree. For each file it downloads (the server
   decrypts), encrypts, makes renditions, and uploads as a new version of the
   same entry, and it sets `enc_name`/`name_mac` on each entry. Progress is
   "which entries have an E2EE current version", so it can resume anywhere.
   The desktop app does this in the background. A browser tab has to stay
   open.
3. Plaintext names, the old server-encrypted versions and the space's
   server key all stay. During conversion, server-side features only see
   files that aren't converted yet.
4. **Confirm** (explicit): the client checks every file opens (header,
   metadata, sample content). The server then clears plaintext names,
   deletes the space's search index and thumbnails (#51, #82), and turns
   the server-encrypted versions into previous versions. Those are kept for
   the version retention period and then released through GC. The server
   key goes when nothing references it anymore.
5. **Abandon** before confirming: each entry's newest server-encrypted
   version becomes current again. E2EE versions stay as previous versions
   until retention ends. Files that only exist as E2EE versions (uploaded
   during conversion) need a client to convert them back.

The UI is honest about the limit: what the server saw before conversion stays
in older database and file backups until they age out. Conversion protects
data from then on. The confirm screen says so.

### 15.5 Converting back

E2EE → server-encrypted is the same in reverse. A client uploads each file's
plaintext, which the server encrypts as a new version. It needs a member with
keys.

### 15.6 E2EE by default for new personal libraries

- **When:** in the release after E2EE leaves beta (slice 13, §19).
- **Setting:** `[e2ee] default_personal_library = "e2ee" | "server"`, also on
  the admin page. New installs get `"e2ee"`. On upgrade, the upgrade notes
  explain the change, and accounts created after the upgrade get `"e2ee"`
  unless the admin sets `"server"` (for example, because users rely on WebDAV
  for their own files).
- **New accounts:** keys are made on the client, so the personal library is
  created at the first sign-in in the browser app or the desktop app, and the
  setup of §18 runs then. "Use server-side encryption instead" is a visible
  choice on that screen, with the tier texts.
- **First sign-in from a client without E2EE** (WebDAV, an older app): the
  server creates a server-encrypted library, as today, so nobody gets locked
  out. It can be converted later (§15.4).
- **Existing accounts and libraries** don't change.
- **Semver-major.** It changes what new accounts get, and path-based tools
  don't work in E2EE libraries. Clients that follow the 1.0 contract (§17)
  handle it.

### 15.7 Tiers

The `failsafe_user` and `pure_user` tiers stay. E2EE becomes the recommended
choice for "Maximum", and the tier texts say what the server can see in each.

## 16. Thumbnails, previews, search, WebDAV, zip (#82, #51, #53)

### 16.1 Client-made thumbnails and previews

- **Renditions:** `thumb` (longest side 256 px) and `preview` (longest side
  1600 px) for images. Later: `pages` (first 3 PDF pages at 1600 px) and
  `poster` (one video frame).
- **Encoding:** WebP where the client can encode it, otherwise JPEG. They're
  re-encoded from decoded pixels with orientation applied, so EXIF and GPS
  data don't carry over. Never SVG.
- **Format:** each one is an `IDE1` blob with the rendition flag (§5.1). It
  has its own random key, wrapped by the version key (chain kind 3, §5.2), and
  metadata `{rendition, width, height, mime}`. Its maker signs
  `"irondrive/v1/rendition" ‖ version_id ‖ rendition_id ‖ SHA-256(blob)`.
- **Upload:** renditions go into the same upload session and are committed
  with their version (§7.1), so a version never shows up with a missing
  thumbnail it was meant to have. Limits: `thumb` up to 64 KiB, `preview` up to
  1 MiB, at most 8 renditions per version. They count toward quota.
- **Server:** it stores `version_renditions(version_id, rendition_id, kind,
  blob_id, size, sig)` and checks the header (§5.5), but never generates
  anything. `kind` is visible, so that view-only links can be served
  previews only (§13.4). That's the file-type hint in §2.
- **Later additions:** a member with write access can add missing renditions
  to an existing version (for example, once clients make PDF pages). It's
  signed the same way.
- **Copies and restores** reuse renditions (§7.3). GC treats them as part of
  their version.
- **Making them:** in the browser, `createImageBitmap` and `OffscreenCanvas`
  in the upload Worker. On the desktop, the `image` crate (JPEG, PNG, WebP,
  GIF, BMP, TIFF). HEIC only where the platform decodes it.
- **Showing them:** thumbnails are decrypted in the crypto Worker into `blob:`
  URLs for `<img>`. Opening originals follows §12.2.7.
- #82 stays server-side for server-encrypted spaces.

### 16.2 Search (later)

No server index for E2EE spaces. The desktop app will keep a local SQLite FTS5
index of names (optionally also text content) in its local database. The
browser builds an in-memory name index from the change feed, one space at a
time (capped, §12.2.9). Later, an encrypted index per user, under the ARK and
synced between that user's devices, could save each device from rebuilding.
That gets its own design when search work starts. v1 already sends what this
needs: change-feed items carry `enc_name` with its key reference.

### 16.3 WebDAV and zip

E2EE spaces aren't offered over WebDAV. The desktop app could serve them
locally later. Zip and folder copy happen on the client: zip streams through
the Service Worker (§12.2.5), and copy reuses blobs (§7.3).

## 17. API and storage changes, semver and #45

**New tables** (additive migrations):

- `e2ee_accounts`: bundles by key version (`sig_alg`, `sig_pub`, `kem_id`,
  `kem_pub`), the encrypted private bundle, continuity signatures.
- `e2ee_slots` (§4.1). `recovery_keys` gets the columns `public_key` and
  `signing_public_key`, plus an `AFTER DELETE ON users` trigger for
  `owner_type = 'e2ee_account'`.
- `device_keys` (on #100's devices: `kem_pub`, `sig_pub`, certificate).
- `e2ee_pins`, and `user_link_secrets` (both encrypted under the ARK).
- `e2ee_contacts` (records, state `invited`/`active`/`stale`, `wait_days`,
  signatures) and `contact_recovery_requests` (§11.4 states and timestamps,
  pending device, signatures).
- `space_epochs`, `e2ee_envelopes` (a new table, so the `space_key_envelopes`
  key doesn't change), `group_epochs`, `group_key_seals`, `node_keys`.
- storage-safety §6 `entries`/`versions`/`blobs`, with the E2EE columns
  `enc_name`, `name_mac`, key references, `version_key_wrap`, `enc_meta`,
  `author_sig`, `state` and `source_version_id`.
- `version_renditions` (§16.1).
- On #46's links: `link_pub`, `link_key_wrap`, `kdf`, `salt`, `access_hash`,
  `has_password`, `allow_download`, `expires_at` and `kind` (live or snapshot),
  plus `link_seals` and `link_snapshot_items`.
- `rotation_sessions` and `escrow_keys`.

**Endpoints** (a sketch, final names in each slice):

- `GET /api/v1/capabilities` (already there, see docs/API.md) gains
  `features.e2ee: {version: 1, beta: true, formats: ["IDE1"], kems: [25722], sig_algs: [1]}`
  (25722 = `0x647a`).
- Account: `POST /api/v1/auth/prelogin`, `GET/POST /api/v1/e2ee/account`,
  `POST/DELETE /api/v1/e2ee/slots[/<id>]`, `POST /api/v1/e2ee/account/rotate`,
  `GET /api/v1/users/<id>/keys` (bundles and continuity signatures). Slice 2
  adds `POST /api/v1/e2ee/password`, `POST /api/v1/e2ee/no-recovery`,
  `GET /api/v1/e2ee/security-log` and the recovery key sign-in
  `POST /api/v1/e2ee/recover/{start,open,finish}` (docs/API.md).
- Devices (#100): `POST /api/v1/devices`, pairing
  `POST /api/v1/devices/<id>/{commit,nonce,reveal,approve}`,
  `DELETE /api/v1/devices/<id>`.
- Contacts: `POST /api/v1/e2ee/contacts`, `POST …/contacts/<id>/accept`,
  `DELETE …/contacts/<id>`. Requests: `POST /api/v1/e2ee/recovery-requests`
  (contact), `POST …/<id>/reject` (user), `POST …/<id>/cancel` (contact),
  `POST …/<id>/device` (the user's new device), `GET …/<id>/slot` (only in
  `ready`), `POST …/<id>/complete`.
- Spaces: `POST /api/v1/spaces` with `encryption_mode: "e2ee"`, genesis and
  envelopes. `GET /api/v1/spaces/<id>/keys?since=`.
  `POST /api/v1/spaces/<id>/epochs`. Grants with envelopes.
- Entries (#97 ID routes): children listing, create, `PATCH` (rename or move
  with a new `enc_name`/`name_mac`/wraps, `If-Match`), trash.
- Versions: start, chunk upload (#110), commit (`If-Match`, `Content-Digest`,
  renditions), `GET …/blob` with `Range`, `POST …/renditions`,
  `GET …/renditions/<id>/blob`.
- Links (#46): create with seals, `GET /api/v1/links/<id>/params`, `PATCH`
  settings, `DELETE` (revoke), the `/s/<id>` page, and content with the access
  token.

**Compatibility.** Every new feature sits behind the `e2ee` capability. Old
clients still work everywhere except inside E2EE spaces, where path routes
answer `409 e2ee_space` and entry JSON has `name: null` and an `enc_name`.
Only accounts that turned on E2EE use the new login.

**Settled: these contract items go into 1.0 (#45)**, as documentation and
small checks with no new features:

1. Entries may be encrypted: `name` can be `null`, and `enc_name` and key
   references may appear. Clients must not assume a name.
2. Path routes may answer `409 e2ee_space`. Writes may require `If-Match`
   (`428`).
3. A format registry for stored blobs (`ID\x01`, `ID\x02`, `IDE1`), with the
   rule that readers reject unknown versions and nothing rewrites a blob in
   place.
4. Capabilities as the way new features are announced, so clients check for a
   feature instead of a version number.
5. Login may answer `e2ee_client_required` for accounts that sign in with a
   client-derived key.

With those in 1.0, all E2EE slices ship as semver-minor releases. The one
semver-major step is the later default switch (§15.6). Migrating existing
spaces to the blob layout (storage-safety §6) is the #45 on-disk change,
semver-major if it lands after 1.0. E2EE doesn't need it to land first.

## 18. User experience

Words used in the UI: *end-to-end encrypted*, *recovery key*, *devices*,
*safety code*, *trusted contact*, *locked*. Algorithm names only appear on the
"Check this app" page and in advanced details.

- **Turning it on** (Settings → Security → End-to-end encryption, or at first
  sign-in once it's the default, §15.6):
  1. Three lines on what changes ("the server can't read these files; if you
     lose every way in, nobody can"). In a browser, also: "In a browser
     you're trusting this server's code. For the strongest protection use
     the desktop app", with a download link.
  2. Password: keep the login password (default), or choose a separate one.
     A strength meter, with Continue disabled below the minimum (§11.3).
     "Open my files with my password" is on, with one line on what turning
     it off means.
  3. **Recovery (required):** "Recovery key" is preselected. The other options
     are "A trusted contact", "Another computer" (approve the desktop app on
     a second computer now, §11.2), "My organisation" (only if enabled) and
     "No recovery". Picking "No recovery" opens a warning that has to be confirmed
     with a checkbox: "I understand that if I lose my password and devices,
     nobody can open my files, not even the server's admins." That's recorded
     and shown in settings. Setup can't finish without one of these. More
     paths can be added any time later.
  4. Recovery key: the #118 page (print it or write it down, then type two
     groups back). Trusted contact: pick a person and a waiting period. Until
     they accept, a banner says "Waiting for Bob to accept". After 7 days
     without an answer, the app asks for another path.
  5. Browser: "Remember this browser?" (off by default, and not offered on a
     computer marked as shared). Desktop: where the drive appears.
- **New device:** sign in → "Approve this device from another device", with 6
  digits and a QR code → on the other device, a banner "New sign-in: Desktop
  on Linux. Approve?" with the same digits, or scan the code → done. Below
  that: "Use recovery key instead" and "Recover with a trusted contact".
- **Sharing:** add a member by name. Next to them: *Verified*, *Known*, *New*
  (with "Compare safety codes"), or *Changed* (blocks until confirmed, with a
  short explanation). Removing a member says "They keep what they already
  had. New files are protected from now on", and lists their links (§10.3).
- **Share link dialog:** live or snapshot. An optional password ("We never see
  this password. Send it separately from the link."). An optional expiry
  date. "Allow downloads", with the text from §13.4. Copy link.
- **Trusted contacts** (Settings → Recovery): add, remove, change the waiting
  period, and see each contact's state. The contact's side: "Help Alice get
  back in", with "Call Alice first and check it's really them", then the
  digits or QR code once the wait is over. The user's side: a banner on every
  device, "Bob asked to recover your account. Access opens on 5 January", with
  [Reject] and [Dismiss].
- **Forgot password:** "Use recovery key" or "Recover with a trusted contact"
  → new password → the device list, to review.
- **Lost everything:** "Start over" explains that old files stay locked and
  are never deleted automatically, and that they open again if the recovery
  key turns up.
- **Converting a space** and **Re-encrypt everything:** a progress bar, and the
  job can be paused or closed and resumed. "Confirm" lists what will happen,
  including the note about older backups.

## 19. Rollout and tests

### 19.1 Slices

Before any slice: #97 → #99 → #98 → #100 are merged, and the §17 contract
items are part of 1.0 (#45). Each slice below is one or a few reviewable PRs,
each with its own tests and green CI, in this order.

Until slice 4 is in, the E2EE setup and the `e2ee` capability only switch on
with `IRONDRIVE_E2EE_DEV=1` (tests and staging). From slice 4, admins can
turn the beta on with `[e2ee] enabled = true`. Slice 12 makes it on by
default.

| # | Slice | PRs and contents | Release |
|---|---|---|---|
| 1 | Crypto crate, vectors, fuzzing | (a) `crates/irondrive-crypto`: wraps, seal v2 with X-Wing, slots, recovery v2, safety and pairing codes, name MACs, metadata, encoders (§4.9), the `IDE1` reader/writer, and the server-side checker. Rendition flag and chain kind 3 included. (b) Vectors (ours, X-Wing, HPKE-PQ, RFC 9180), property tests, `cargo fuzz` targets, the second-implementation check. (c) WASM build and bindings, the vectors in headless browsers in CI, size and speed numbers | No release (no user-visible change) |
| 2 | Account keys, slots, recovery | (a) `e2ee_accounts`, slots, prelogin and client-derived login, password slot with the strength rule, recovery key v2, the "no recovery" record, the capability (`beta: true`). (b) Devices: #100 tokens with device keys, pairing (digits and QR), certificates, revoke, "Secure my account". Tested with a native test client built on the crate | semver-minor |
| 3 | Browser client | `web/` app under `/app/`: crypto and Argon2id Workers, WASM with SRI, CSP and Trusted Types, session vs remembered browser, setup flow (§18), unlock, device approval, the signed app manifest and "Check this app" | semver-minor |
| 4 | File format, upload and download | (a) Server: storage-safety §6 tables and the blob store trait for E2EE libraries and spaces (shared with #52/#85), the E2EE personal library, ID-only routes and `409 e2ee_space`, upload and commit with the §5.5 checks, mandatory `If-Match`, conflict versions, quota, trash, integrity scan, change-feed items, keyring objects. (b) Browser: client-rendered file browser, upload Workers with resume, Service Worker downloads and media ranges, sandboxed previews, client-side zip | semver-minor |
| 5 | Spaces and sharing | (a) E2EE spaces, signed envelopes and grants, pending grants, safety codes and pins. (b) Groups and group keys. (c) Rotation: epochs, the freshness rule, removal, rotation sessions, "Re-encrypt everything" | semver-minor |
| 6 | Share links | #46 for E2EE spaces: link keys and seals, live and snapshot links, password, expiry, downloads on/off, revoke, the link page, #87 limits. Needs #46's server side first | semver-minor |
| 7 | Trusted contacts | Contact slots and records, the request state machine, notifications (#80 email where it exists), both sides of the UI | semver-minor |
| 8 | Desktop app | In [irondrive-desktop](https://github.com/IvanCampos11/irondrive-desktop), following its `docs/design.md` §12. (a) Tauri 2 skeleton and signed updates. (b) Drive core, headless: change feed, on-demand verified downloads, uploads with `If-Match`, conflict copies, offline queue, mass-delete pause, tested against a real server. (c) The drive on Linux (FUSE), Windows (Cloud Files) and macOS (File Provider), with cache, pinning and status icons. (d) E2EE in the drive: key store, pairing, E2EE spaces. (e) The cross-client end-to-end job (§12.4) | Desktop repository: its own 0.x releases. Here: no release, or semver-minor for a "Get the desktop app" link |
| 9 | Thumbnails and previews | Renditions in commits and server checks, generation in both clients, display, previews for view-only links | semver-minor |
| 10 | Conversion | To and from E2EE, staged sessions, confirm and abandon, moving that space to the blob layout first if #45 hasn't | semver-minor |
| 11 | Organisation escrow | Settings, `irondrive escrow keygen`/`recover`, consent prompts, audit entries | semver-minor |
| 12 | Leaving beta | Findings from the outside review fixed, `beta: false`, the beta label dropped, E2EE available by default | semver-minor |
| 13 | E2EE by default for new personal libraries | §15.6: the setting and the first-sign-in flow | **semver-major** |

The outside security review starts once slices 1–7 are merged, and covers the
crate, the formats, the server checks and the browser's key handling. The
desktop app is added once slice 8 is in. E2EE doesn't leave beta (slice 12)
until its findings are fixed. The budget is settled when the review is booked.

Later, without a slice yet: client-side search (§16.2), size padding (§5.6),
ML-DSA signatures (§3.3), requiring several contacts to agree (§11.4),
the verifier extension (§12.2.8), and PDF pages and video posters (§16.1).

### 19.2 Tests

- **Test vectors** (JSON in the crate, made by a separate Python
  implementation of the formats that is itself checked against the upstream
  vectors) for every construction: header,
  chunks, wraps, seals for every registry entry (§4.8), slots, recovery v2,
  safety codes, pairing codes (digits and QR), name MACs, metadata,
  renditions, link keys and access tokens, and the encoders of §4.9. The
  native and WASM builds must produce and accept exactly the same bytes.
  Seals use fixed seeds and fixed encapsulation randomness, through the
  `hazmat` features, in tests only.
- **Upstream vectors:** X-Wing draft vectors, HPKE `0x647a` vectors from
  draft-ietf-hpke-pq, and RFC 9180 key-schedule vectors. A test-only job opens
  our seals with `hpke-rs` as a second implementation.
- **Negative vectors:** a flipped bit in each header field; a chunk swapped
  from another file or version; reordered, dropped or extra chunks; a missing
  last chunk; a wrong commitment; a wrap moved to another node; a seal with a
  bad or unknown signature; an unknown version, AEAD, flag, KEM or `sig_alg`;
  a seal whose `info` names a different recipient; non-zero bytes after
  `size`.
- **Property tests:** round trips for random sizes around chunk boundaries
  (0, 1, 2^s−1, 2^s, 2^s+1, …), all allowed chunk shifts, and padded files.
- **Cross-client:** native → headless browser and back, in Chromium, Firefox
  and WebKit. The WebCrypto content path and the WASM fallback produce the same
  bytes.
- **Fuzzing:** `cargo fuzz` targets for the header parser, chunk reader, key
  chain, seal, slot, recovery key, metadata and encoders. The server parses
  untrusted headers, so its checker is fuzzed too. Each target runs for a
  few minutes in CI on every crate change, and longer on a schedule.
- **Server tests (no keys):** digest mismatch refused; stale key refused;
  `If-Match` mismatch stored as a conflict; missing `If-Match` → `428`; quota
  counted in ciphertext, renditions included; integrity scan finds a flipped
  bit and deletes nothing; restoring an older database reports newer blobs
  and deletes none; a rotation without an owner envelope refused; deleting
  the last slot or the last recovery path refused; a re-key of a live link's
  target without the link seal refused; link revoke and expiry remove only
  link rows; the download route refused with downloads off; an abandoned
  rotation session changes nothing; a non-E2EE KEM ID refused.
- **Trusted contacts:** every state transition, and every refused one: slot
  not released before `ready`, rejection signed by the wrong key, second open
  request, request inside the 7-day block, waiting period outside 7–30, clock
  going backwards, restart of open requests after a restore, removal of a
  contact cancelling its request.
- **Browser (Playwright):** any CSP or Trusted Types violation fails the test;
  a corrupted chunk makes a Service Worker download fail and leaves no
  complete file; an upload resumes after a reload; a changed file restarts with
  a new version key; session mode forgets keys on reload; the remembered
  browser survives a reload.
- **Desktop drive:** concurrent edits give a conflict copy and never an
  overwrite; offline edits replay in order; mass deletes pause in both
  directions; a missing drive folder, mount, cache or database pauses the
  drive; eviction never removes pinned files or unuploaded changes; a remote
  delete of a locally edited file keeps the edit as a new entry; range reads
  of E2EE files return only authenticated chunks; the updater refuses an
  unsigned or older bundle. The desktop repository's design lists its fault
  injection runs.
- **Fault injection:** crash between blob write and commit, mid-rotation,
  mid-conversion and mid-contact-recovery. In every case, every file still
  opens afterwards.
- **Format freeze:** once slice 1 is merged, any byte change to a format needs
  a new version number and new vectors. Old vectors stay forever.

## 20. Requirements check (storage-safety §5)

| Requirement | Where |
|---|---|
| 1. Recovery chosen once; explicit "no recovery"; never delete undecryptable files | §11, §11.4, §18, §11.6 |
| 2. Account key wrapped per device, password and recovery key; device approval; revoking removes a wrap and token | §4.1, §11.2, §7.5, §10.4 |
| 3. Per-file-version keys, wrapped key in blob header and database | §4.3, §5.2 |
| 4. Ciphertext hashes; AEAD binds file ID, version and chunk index | §5.3, §5.5, §14 |
| 5. Atomic writes, mandatory `If-Match`, conflicts kept | §7.1, §7.2, §12.3.4 |
| 6. Rotation by key versions, nothing stranded | §4.4, §10 |
| 7. Client-side sealing, owner always has an envelope | §4.7, §8 |
| 8. Share links: fragment key, entry IDs, trash suspends, revoke never touches data, Argon2id link password, #87 | §13 |
| 9. Backups are the same blobs and rows; hashes verified; client-side check | §14 |
| 10. Opt-in, reversible until confirmed | §15.4, §15.5 |

## 21. Decisions

All questions are settled.

1. **E2EE in the browser as well as in apps?** Yes. It works in the browser
   and in a new desktop app, and we recommend the desktop app for the
   strongest protection (§12).
2. **Password unlock on by default?** Yes, with Argon2id and a minimum
   strength, and a setting to turn it off (§11.3).
3. **Recovery path required at setup?** Yes. The recovery key is preselected,
   and "No recovery" comes only after an explicit warning (§11, §18).
4. **Organisation recovery?** It's in the design. It's built last, off by
   default, and never enrols anyone silently (§11.5, slice 11).
5. **Server sees sizes and folder structure, not names?** Accepted. Optional
   size padding comes later, and v1 readers already handle it (§5.6).
6. **No server search or thumbnails for E2EE?** Accepted. Clients make
   encrypted thumbnails and previews and upload them with the file (§16.1).
   Client-side search comes later (§16.2).
7. **Member removal?** Lazy rotation, plus a "Re-encrypt everything" action
   (§10).
8. **§17 contract items in 1.0 (#45)?** Yes. E2EE ships after 1.0 as beta
   behind the `e2ee` capability (§17, §19).
9. **Post-quantum?** From day one. Every account has X25519 and ML-KEM-768
   keys. Every public-key seal is HPKE with X-Wing (`0x647a`), and there's no
   classic-only mode. Signatures are Ed25519 with an algorithm ID for ML-DSA
   later. Safety codes cover both public keys. Contents stay AES-256-GCM.
   Post-quantum TLS belongs to the proxy deployment (§3).
10. **Outside security review?** Yes, before leaving beta. The budget is
    settled when it's booked (§19.1).
11. **Converting existing spaces?** Allowed. The UI notes that older backups
    still hold what the server saw before (§15.4).

Also settled:

- **Trusted-contact recovery** with a 7–30 day waiting period the user can
  stop (§11.4).
- **Share links** with an optional client-side password, expiry, downloads on
  or off, and revoking that never deletes data (§13).
- **E2EE by default for new personal libraries** after beta (§15.6).
- **Browser and desktop clients** specified in full, with a feature matrix,
  one format, and cross-client vectors (§12).
