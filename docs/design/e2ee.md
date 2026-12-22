# End-to-end encryption

Status: design for #44, not implemented. It builds on
`docs/design/storage-safety.md`: §5 there lists the requirements this design
has to meet (checked one by one in §20 below), and §6 there describes the
entries/versions/blobs model this design uses. The recovery key is the one
added in #118.

## 0. Decisions in short

- E2EE is **opt-in per space and per personal library**. Existing spaces,
  tiers and on-disk formats don't change.
- **Keys:** a random account root key, opened by one of several *slots*
  (device, password, recovery key, and optional organisation escrow). Below
  that: X25519/Ed25519 account keys → per-space root key with *epochs* →
  per-folder keys → per-file keys → per-version keys → content.
- **Algorithms:** AES-256-GCM, HKDF-SHA256, Argon2id, HPKE (RFC 9180) with
  X25519, Ed25519, SHA-256. All exist in RustCrypto and, apart from Argon2id
  and HPKE, in WebCrypto. One Rust crate implements the formats for the
  server (parsing and checks only), native clients and the browser (WASM).
- **File format `IDE1`:** versioned header, chunked AES-256-GCM in the STREAM
  construction (chunk index and last-chunk flag in the nonce, header hash as
  associated data), key commitment, fixed-size chunks for random access.
- **Names** are encrypted. The server still sees folder structure, sizes and
  timing. Uniqueness inside a folder is enforced through a keyed name hash.
- **Rotation is lazy and can't strand data:** removing a member starts a new
  epoch, and every write has to use keys from the current epoch. Old keys
  stay as long as anything references them.
- **Recovery:** the #118 recovery key (same format and table, generated on
  the client). "No recovery" is an explicit one-time choice. The server holds
  no escrow by default. Organisation escrow is a separate admin opt-in that
  users are told about.
- **The server keeps working without keys:** ciphertext hashes for upload
  checks, #99 fingerprints and the integrity scan; quota, trash, versions,
  backups and GC unchanged; `If-Match` conflicts are stored as conflict
  versions.
- **Release:** the 1.0 contract (#45) reserves encrypted entries and the
  format registry, so E2EE itself ships later as semver-minor behind a
  capability.

## 1. Goals and non-goals

Goals:

- In an E2EE space or library, file contents and names can only be read on
  members' devices. The server, its operator, its backups and anyone who
  steals any of them only see ciphertext.
- Losing a device or forgetting a password doesn't lose files while one
  recovery path is left. Anything the server does on its own (purges, GC,
  quota, integrity scan, restore) works without keys and never destroys data
  because it can't read it.
- Existing data keeps working exactly as today.

Not in v1:

- Hiding sizes, folder structure, access patterns or membership.
- Protecting web-app users from a server that serves malicious JavaScript
  (§12 explains the limit and what the desktop app changes).
- Server-side search, thumbnails, WebDAV and zip for E2EE spaces (§16).
- Post-quantum public-key encryption. Every sealed object carries a KEM ID so
  a hybrid KEM can be added later (§21, question 9).
- Sharing a single file or folder with a user outside a space. The key model
  supports it (seal a folder or file key to them). It isn't part of v1.

## 2. Threat model

What the server can see in an E2EE space:

| Item | Visible to the server |
|---|---|
| File contents, file and folder names, space names | No |
| Client-set modification times, MIME types, plaintext hashes | No (encrypted metadata) |
| Folder structure: parent of each entry, file or folder, number of children | Yes |
| Sizes | Yes, to within 16 bytes per MiB plus the header (no padding in v1) |
| Name length | Rounded up to 32 bytes |
| Whether two names in the same folder are equal (e.g. delete, then re-create) | Yes (§6.2) |
| Upload times, number of versions, which account and device wrote them | Yes |
| Ciphertext hashes | Yes |
| Members, permissions, groups and group names, public keys | Yes |
| Devices (names, last used), and which recovery paths an account has | Yes, but not the secrets |
| Who downloads what and when, IP addresses | Yes |
| Share links: target entry, expiry, use count | Yes. The link key: no |

| Attacker | Can | Can't |
|---|---|---|
| Curious or compromised server (reads DB, blobs, memory, logs) | See the metadata above | Read contents or names |
| Actively malicious server | Delete, withhold, or serve an older version as current (detected for entries a client has seen before, §7.6). Swap a user's public key (caught by safety codes, §9). Serve malicious web JavaScript (§12) | Forge, swap, reorder or truncate content undetected. Get a key it knows accepted into a space (envelopes and grants are signed, §8) |
| Thief of the database, a backup or the blob store | Offline guessing against password slots (Argon2id, 64 MiB) | Anything against device, recovery or escrow slots (random keys) |
| Thief of an unlocked device | Everything that account can read, while it is unlocked | Keep access after "Remove device" (token and slot go). After "Remove and secure account", it also can't read anything written later (§10.4) |
| Removed member | Keep what they could already read (unavoidable) | Read anything written after removal, even with the server's help |
| Share link holder | The linked item (snapshot or live), nothing else | Reach the parent folder or other links |

Out of scope: traffic analysis, malware on an unlocked device, denial of
service by the server, rollback of entries a client never saw, coercion, and
quantum attacks on X25519 (see §21, question 9).

## 3. Algorithms

| Use | Choice | Why |
|---|---|---|
| Content and key wraps | AES-256-GCM | Hardware-fast on every target, in WebCrypto, already used by the server. Nothing uses random nonces under a long-lived key: content keys exist for one file version and use counter nonces, and each wrap derives a fresh key (§4.6) |
| Subkeys | HKDF-SHA256 | WebCrypto and RustCrypto. Seal v1 and #118 already use it |
| Passwords | Argon2id, 64 MiB, t=3, p=1 (KDF v1, same as the server today) | Memory-hard. Parameters are fixed per KDF version inside the client, so a server can't lower them |
| Public-key sealing | HPKE base mode, RFC 9180: DHKEM(X25519, HKDF-SHA256), HKDF-SHA256, AES-256-GCM | The standard form of what seal v1 does by hand. The KEM ID allows a hybrid post-quantum KEM later |
| Signatures | Ed25519 | Small and deterministic, in WebCrypto (Secure Curves) and RustCrypto |
| Hash | SHA-256 | Ciphertext fingerprints (#99), commitments, safety codes |
| Key commitment | HMAC-SHA256 of the header under a key derived from the file version key | AES-GCM isn't key-committing. This stops one ciphertext from opening under two keys |

XChaCha20-Poly1305 was considered. Its 192-bit nonce makes random nonces
safe, but this design never needs random nonces under a long-lived key, and
it would put WASM on the content hot path in browsers. Every header has an
`aead` ID, so it can be added later.

Libraries: the RustCrypto crates already in `Cargo.toml` (`aes-gcm`, `hkdf`,
`argon2`, `x25519-dalek`), plus `ed25519-dalek` and `hpke`. The browser runs
the same crate compiled to WASM. WebCrypto AES-GCM may handle content chunks
when it's faster, checked against the same test vectors.

Existing formats we looked at: **age** has no key hierarchy, can't add a
recipient without rewriting the file, and doesn't bind file IDs.
**Cryptomator** vaults have one password per vault and no multi-user sharing.
**Tink**'s streaming AEAD is the same construction as §5, but has no Rust or
browser implementation. **OpenPGP** (as in Proton Drive) has a large surface
and is heavy in browsers. §5 follows the STREAM design used by age and Tink,
specified here with our own test vectors.

## 4. Key hierarchy

```
 device key ──┐
 password ────┤ slots
 recovery key ┤
 org escrow ──┘
      └─► account root key (ARK, 32 random bytes)
            ├─► account key bundle: X25519 private key, Ed25519 private key
            ├─► personal library root key (wrapped directly)
            └─► contact pins (safety codes this user has seen)

 account X25519 public key ─► space envelope (root key, one per epoch)
 group X25519 public key ──► space envelope for group-owned or group-shared spaces

 space root key, epoch e
   └─► folder key (versions) ─► … ─► file key (versions) ─► version key
                                                              ├─► content
                                                              ├─► metadata
                                                              └─► thumbnail key
```

### 4.1 Account root key and slots

The ARK is generated on the client when E2EE is turned on and never leaves a
client unwrapped. Each way of opening it is a slot:

| Slot | How the ARK is wrapped | Notes |
|---|---|---|
| Device | HPKE seal to the device's X25519 public key; `info = "irondrive/v1/slot/device" ‖ user_id ‖ device_id` | The device private key never leaves the device |
| Password | AES-256-GCM wrap (§4.6) under a key derived from the password (§11.3) | Optional. On by default because the web app needs it |
| Recovery | HPKE seal to the recovery public key (§11.1) | The #118 recovery key |
| Organisation | HPKE seal to the organisation's escrow public key | Only on servers where an admin turned it on (§11.4) |

The server refuses to delete an account's last slot (storage-safety rule 5).

### 4.2 Account key bundle

The ARK encrypts the account's X25519 and Ed25519 private keys. The public
bundle `{user_id, key_version, x25519_pub, ed25519_pub, created_at}` is
signed with the Ed25519 key. A new bundle (rotation, §10.4) also carries a
*continuity signature* from the previous signing key, so other users' clients
can tell a planned key change from a suspicious one.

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
- A flat model (space key wraps every file key directly) was considered. It
  makes rotation simpler but can't share a folder without sharing the whole
  space.

The personal library uses the same tree. Its root key versions are wrapped by
the ARK instead of sealed in envelopes.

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
| Metadata key | `HKDF(ikm = VK, salt = "", info = "irondrive/v1/meta")` |
| Commitment key | `HKDF(ikm = VK, salt = "", info = "irondrive/v1/commit")` |

Thumbnails get their own random key wrapped by VK (§16).

### 4.6 Wrap format (symmetric, v1)

`salt (16) ‖ nonce (12) ‖ ciphertext (32) ‖ tag (16)`, 76 bytes.
Key: `HKDF(ikm = parent key, salt, info = "irondrive/v1/wrap")`. Associated
data: `kind ‖ child_id ‖ child_key_version ‖ parent_id ‖ parent_key_version`.
Because the associated data is bound, the server can't move a wrap to
another node or key version.

### 4.7 Envelope format (sealed to a public key, v2)

HPKE base mode with `info = "irondrive/v1/envelope" ‖ space_id ‖ epoch ‖
recipient_type ‖ recipient_id ‖ recipient_key_version`. Stored as
`kem_id (2) ‖ enc (32) ‖ ciphertext (32 + 16)`, together with `sealer_id`,
`sealer_key_version` and an Ed25519 signature by the sealer over
`"irondrive/v1/envelope-sig" ‖ info ‖ enc ‖ ciphertext`. Recipients ignore
envelopes not signed by someone they trust as a member (§8, §9). Otherwise a
server could seal a key it made up to a member's public key and read
everything written under it afterwards.

The existing seal v1 (server-side, `members` spaces) stays for those spaces.

## 5. File format `IDE1`

The server-side formats `ID\x01` (single-shot) and `ID\x02` (STREAM) stay
for server-encrypted spaces. E2EE blobs use a new magic number so nothing can
confuse them.

### 5.1 Header

All integers are big-endian.

| Offset | Size | Field |
|---|---|---|
| 0 | 4 | magic `IDE1` (`49 44 45 31`) |
| 4 | 1 | format version, `1` |
| 5 | 1 | AEAD ID, `1` = AES-256-GCM |
| 6 | 1 | chunk shift `s`, 16 ≤ s ≤ 24 (plaintext chunk = 2^s bytes, default 20 = 1 MiB) |
| 7 | 1 | flags, `0` (readers reject unknown bits) |
| 8 | 4 | header length `H`, 114 ≤ H ≤ 65,536 |
| 12 | 16 | entry ID |
| 28 | 16 | version ID |
| 44 | 32 | nonce seed (random) |
| 76 | 2 | key chain length `K` |
| 78 | K | key chain (§5.2) |
| 78+K | 4 | metadata length `M`, at most 16 KiB |
| 82+K | M | encrypted metadata (§6.3) |
| H−32 | 32 | key commitment: `HMAC-SHA256(commitment key, header[0 .. H−32])` |

Entry and version IDs are random UUIDs chosen by the client before encrypting,
so they can be bound into the blob. The server rejects IDs that already exist.

### 5.2 Key chain

A list of up to 64 records, each 117 bytes:
`kind (1) ‖ child_id (16) ‖ child_key_version (4) ‖ parent_id (16) ‖
parent_key_version (4) ‖ wrap (76)`. Kind 1 wraps the version key under a file
key version. Kind 2 wraps a node key version under its parent's. The records
go upwards: each record's parent is the next record's child, and the last one
is wrapped by the space root at some epoch. The records are byte-for-byte the
same wraps that are stored in the database.

The 64-record limit caps E2EE folder depth at 62 levels below the root.

With the chain, a blob plus the space root key opens the file even if its
database rows are gone (storage-safety §5.3). Moves and renames later don't
make the chain invalid, because key versions are never changed, only added.

### 5.3 Chunks

```
content key = HKDF(VK, salt = nonce_seed, info = "irondrive/v1/content")
chunk i     = plaintext[i·2^s .. (i+1)·2^s)
nonce_i     = u64(i) ‖ 00 00 00 ‖ last_i        (last_i = 01 on the last chunk, else 00)
aad         = SHA-256(header[0 .. H])
stored_i    = AES-256-GCM(content key, nonce_i, chunk i, aad)   (chunk length + 16)
```

- Every chunk except the last holds exactly 2^s plaintext bytes. The last
  holds 0 to 2^s and has `last = 01`. An empty file is one empty last chunk.
- File ID and version are bound through the header hash in the associated
  data. Chunk index and last-chunk flag are bound through the nonce. A chunk
  that is moved from another file or version, reordered, dropped or truncated
  fails authentication. A stream that ends without a last chunk, or continues
  after it, is an error.
- Chunk `i` starts at `H + i·(2^s + 16)`, so readers can seek (video, range
  requests) without reading the whole file.
- No nonce is ever reused: a version key encrypts exactly one blob, and
  copies reuse the blob instead of encrypting again (§7.3).

### 5.4 Reading

Parse the header strictly: bounded lengths, and unknown version, AEAD, flags
or chunk shift → `unsupported_format`. Then unwrap the chain, derive the keys,
check the commitment in constant time, decrypt the metadata, then the chunks.
Clients write downloads to a temporary file and rename it only after the last
chunk verifies (rule 1 on the client too), so a failed check never leaves a
partly written file that looks complete.

### 5.5 What the server checks without keys

On every commit:

- Magic, version, AEAD, flags and chunk shift are known, `H` is in range, and
  entry and version IDs match the request.
- The key chain is well formed and equal to the database wraps it refers to.
  Its first record wraps this version under a fresh key version of this
  entry's file key (or one created in the same commit).
- The metadata bytes equal the `enc_meta` sent with the commit.
- The length is a valid chunk layout: with `r = L − H`, `n = ⌈r / (2^s+16)⌉`
  and the last chunk `r − (n−1)(2^s+16)` between 16 and 2^s+16.
- SHA-256 of the whole blob equals the `Content-Digest` the client sent.

The server can't check that chunks decrypt. A client that uploads garbage
only harms itself, and the version's author signature (§7.6) shows who did.

## 6. Names, folders and metadata

### 6.1 Names

`enc_name` = AES-256-GCM under
`HKDF(parent folder key version, salt (16, random), "irondrive/v1/name")`,
with associated data `entry_id ‖ parent_id ‖ parent_key_version`. Plaintext
is UTF-8 NFC, at most 255 bytes, padded to a multiple of 32 bytes. Stored
with the key version it was made under. Space names are encrypted the same
way under the root key. Group names stay readable, because groups are part
of the server's account management.

### 6.2 Uniqueness inside a folder

`name_mac = HMAC-SHA256(folder name key, "irondrive/v1/name-mac" ‖ NFC(name))`,
where the folder name key is `HKDF(first key version of the folder,
"irondrive/v1/name-mac")`. The server enforces `UNIQUE(parent_id, name_mac)`
among live entries, so the no-clobber rule from #106 still holds. The name
key doesn't rotate with the folder, so existing MACs stay comparable. Cost:
the server sees when a name repeats inside a folder. A removed member who
kept a folder's first key could, with the server's help, test guesses for
names in that folder. Names stay case-sensitive, as they are on disk today.

### 6.3 Version metadata

Canonical JSON (strict parser, duplicate keys rejected):
`{name, path, size, mtime, mime, sha256}`. `path` is the list of ancestor
names at write time and `sha256` is the plaintext hash, which sync clients use
to detect unchanged files. Encrypted with the metadata key, nonce
`00…01` (the key is used exactly once), and associated data
`"irondrive/v1/meta" ‖ entry_id ‖ version_id`. Stored in the header and in
`versions.enc_meta`. Metadata of a version never changes.

## 7. Writes, versions and sync (#97–#100)

E2EE spaces are ID-only. Path routes need names, which the server doesn't
have, so they answer `409 e2ee_space`. #97's ID routes are the API.

### 7.1 Upload

1. The client picks a version ID, version key and nonce seed. It makes sure
   every key on the path is fresh (§4.4) and prepares new key versions if any
   are stale.
2. It starts an upload with the declared ciphertext size and
   `Content-Digest`. Quota is reserved now (`507` when over).
3. It uploads through the existing chunked upload (#110). Transport chunks
   are byte ranges of the ciphertext and independent of crypto chunks.
4. Commit: the server assembles the blob durably (temp file, fsync, rename,
   folder fsync), runs §5.5, and in **one transaction** inserts the new key
   versions, the version row and, if `If-Match` still matches, moves the
   entry's current version.

A new file is created by its first commit (`enc_name`, `name_mac`, file key
wrap). If the name is taken, the response is `409 name_taken` with the
existing entry's ID. The uploaded blob stays staged for 24 hours, so the
client can commit it as a new version of that entry or under another name
without uploading again.

### 7.2 `If-Match` and conflicts

- A version commit on an E2EE entry without `If-Match` gets
  `428 precondition_required`. `If-Match` is mandatory (storage-safety §5.5).
- On a mismatch the upload isn't thrown away. It is stored as a version with
  `state = 'conflict'` (not current), and the response is `412` with the
  current and conflict version IDs. A client crash right after loses
  nothing.
- Conflict versions appear in version history and count toward quota. The UI
  offers "Use this one", "Keep both" (a new entry using the conflict blob,
  §7.3) or "Move to trash". Sync clients keep both automatically
  (`name (conflict, Laptop, 2026-12-22)`).
- Renames, moves and trash also take `If-Match` (#99). They are cheap to
  retry, so a mismatch is a plain `412`.

### 7.3 Copy and restore without uploading again

A copy (or "keep both", or restoring an old version as current) is a new
version row that points at an existing blob. Its version key is wrapped under
the target file key, and its signed record names `source_version_id`.
Readers accept a header whose IDs are the source's when the signed record
says so. Blob reference counting is §6 of storage-safety.

### 7.4 Change feed (#98)

The same feed and cursors. E2EE items carry `id`, `parent_id`, `kind`,
`enc_name` with its key reference, `name_mac`, current version, `deleted_at`,
and never plaintext. New epochs, node key versions, envelopes and slots also
show up in the feed, so clients keep their key cache current without polling
a separate endpoint.

### 7.5 Device tokens (#100)

An E2EE device is a #100 device token plus the device's public keys, a
certificate signed by the account key (§11.2) and a device slot. Revoking a
device deletes the token and the slot in one transaction. A browser session
counts as a device only if the user picked "Trust this browser".

### 7.6 Authorship and rollback

Every version row carries an Ed25519 signature by its author's account key
over `"irondrive/v1/version" ‖ entry_id ‖ version_id ‖ previous_version_id ‖
ciphertext SHA-256 ‖ SHA-256(enc_meta) ‖ device_id ‖ source_version_id`.
Clients show "Edited by Alice" as verified, or "unverified" for an unknown
key. Sync clients remember the newest version they saw per entry and warn if
the server later presents an older one as current without a signed restore.
Read-only members hold the key too, so they could produce valid ciphertext;
the server enforces write permission, and the signatures show who wrote what.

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
state (§9), seals the current epoch (and, unless "new files only" is picked,
all earlier ones) and sends the signed grant and the envelopes in one
request.

If the invitee hasn't turned on E2EE yet, the grant waits, like today's
pending envelopes with `sealed_key IS NULL`. The admin signs the grant, and it
is filled only by that admin's devices, or by another admin after a prompt
("Bob is waiting for access to Photos, granted by Alice"). Members' clients
never fill grants on their own. Otherwise the server could make up a grant for
a key it controls and wait for someone to fill it.

### 8.3 Groups

Each group has an X25519 key pair per group epoch. The private key is sealed
to each member in signed envelopes by the group's owner or managers. Spaces
owned by or shared with a group seal their root key to the group key, so
adding someone to a group is one envelope, whatever the number of spaces.
Removing someone starts a new group epoch and marks every space sealed to the
group as `rotation_pending` (§10.3).

Deleting a group that owns E2EE spaces (#104 moves them to the group owner):
the server refuses until the owner's client has sealed those spaces' epochs
to the owner directly ("Keep access to 3 spaces before deleting this group").

### 8.4 The owner always keeps an envelope

Every epoch of every E2EE space has an envelope for the owner (user or owning
group). The server refuses any change that would leave an epoch without one
(storage-safety §5.7 and rule 5).

## 9. Safety codes and trust on first use

- **Safety code:** `SHA-256("irondrive/v1/safety-code" ‖ user_id ‖ ed25519_pub ‖
  x25519_pub)`. The first 20 bytes are shown as a 48-digit number in 12
  groups of four, plus a QR code. Two people compare codes in person or over
  a call.
- **Pins:** the first time a client seals to someone, it pins their code. Pins
  are stored encrypted under the ARK, so all of a user's devices share them.
  States shown next to a name: *Verified* (compared), *Known*, *New*,
  *Changed*.
- **Changed:** a new bundle with a continuity signature from the old key shows
  a notice ("Alice updated her keys") and is accepted. Without one (an account
  that started over, §11.5) the client won't seal to that person until the
  user has compared codes and confirmed.
- **Limit:** on a small server, most colleagues will show as *New* the first
  time, so a server that adds a fake account with a made-up key is only caught
  if people compare codes. The UI suggests comparing codes when a space is
  first shared.

## 10. Rotation and removal

### 10.1 New epoch (lazy rotation)

A client makes a new random root key (epoch e+1), a signed epoch record, and
envelopes for every remaining member and the owner, and commits it all at
once. From then on, the freshness rule (§4.4) makes each write re-key its
path before writing. Nothing is re-encrypted or deleted, and old epochs stay
readable for old data. Live links on a re-keyed path get a wrap of the new
key in the same commit (§13).

### 10.2 Atomic, and never stranding data

- Every key change is one request and one transaction, with a
  compare-and-swap on the expected epoch, slot or key version (`409` on
  mismatch).
- The client opens every wrap and envelope it made before sending them, as
  #118 does.
- Inside the transaction the server checks: each epoch still has an owner
  envelope; each account keeps at least one slot; every key version
  referenced by a wrap, version, entry or link still exists.
- Big batches (full re-encryption, §10.5; converting a space, §15) are staged
  under a session ID. Nothing is visible until a final commit checks the
  batch is complete and switches it in one transaction. An abandoned session
  expires after 7 days and leaves everything as it was.
- Key versions are deleted only by GC, after nothing references them, with
  the same grace period as blobs.

### 10.3 Removing a member

One transaction removes the grant and the member's envelopes and marks the
space `rotation_pending`. The removing admin's client starts the new epoch
right away in the same dialog. If it couldn't (tab closed), any current
member's client finishes it next time it opens the space. Until then, the
server refuses writes with `409 rotation_pending`, so nothing new is written
under keys the removed member knows. The dialog also lists links the removed
member created and offers to revoke them. Links are bearer secrets and don't
end with membership.

### 10.4 Removing a device

- **Remove device** (lost, but probably wiped): delete its slot, token and
  certificate.
- **Remove and secure my account** (stolen): also make a new ARK and a new key
  bundle with a continuity signature. The new ARK is sealed to every
  remaining device, recovery and organisation slot without needing their
  secrets (all public-key seals); the password slot asks for the password in
  the same flow. Every space the user can read is marked `rotation_pending`.

### 10.5 Full re-encryption

For a suspected key leak. Each file is re-encrypted on a client as a new
version under fresh keys (resumable, per file), and names are rewritten under
fresh folder keys. Old versions stay until version retention ends, because
deleting them early would break rule 2. Until then the leaked keys still open
them, and the UI offers "Delete old versions now" as an explicit choice.

## 11. Devices and recovery

### 11.1 The recovery key (from #118)

The same key as #118: 28 random bytes plus a 2-byte checksum, shown as 48
Crockford base32 characters in 12 groups, with the same forgiving parser, the
same "shown once, type part of it back" page and the same `recovery_keys`
table (`owner_type = 'e2ee_account'`, `version = 2`). What's different for
E2EE accounts:

- It's generated on the client and never sent to the server.
- The row stores public keys instead of a symmetric wrap.
  `HKDF(secret, salt = row salt, info = "irondrive/recovery/v2/x25519" ‖
  user_id)` gives an X25519 private key, and `…/ed25519` an Ed25519 seed.
  The row keeps both public keys (two additive nullable columns) and an HPKE
  seal of the ARK in `wrapped_key`.
- "Check my recovery key" derives the public keys and compares them. Nothing
  is decrypted on the server.
- When the ARK changes (§10.4), any device can seal the new one to the
  recovery public key without anyone typing the paper key.

A #118 key made before E2EE can't carry over, because the server generated
and displayed it. Turning on E2EE issues a new one. The old row keeps working
for the server-side tier until the personal library is converted.

**Recovering:** signed out, the user enters a username and recovery key. The
client signs a server challenge with the recovery Ed25519 key, and the server
checks it against the stored public key (rate-limited as in #118). The client
then opens the ARK through the recovery slot and sends a new password slot
and login verifier. In one transaction the server stores them, signs out
every session and token as #118 does, and records a security notice. With
two-factor login (#49) on, recovery asks for it too. If that's lost as well,
an admin can turn 2FA off after checking who the person is. Doing so restores
sign-in, never file access.

### 11.2 Adding a device

1. The new device signs in (password, plus 2FA if on) and gets a *pending*
   #100 token. That token can finish approval and nothing else.
2. Pairing uses a commit–reveal step, so a server in the middle gets one
   one-in-a-million guess per attempt. The new device posts
   `SHA-256(device public keys ‖ R)`. An approving client posts a random `N`.
   The new device then reveals its keys and `R`. Both screens show 6 digits
   taken from `SHA-256("irondrive/v1/pairing" ‖ keys ‖ R ‖ N)`. Scanning a QR
   code from the new device's screen skips the digits.
3. On the approving side (another device, or a web session unlocked with the
   password), the user confirms "Approve *Pixel 9*?". That client seals the
   ARK to the new device and signs a certificate `{user_id, device_id,
   public keys, name, created_at}`. One commit stores the slot and
   certificate and upgrades the token.
4. Without another device: the recovery key, or the password if the password
   slot is on, opens the ARK on the new device, which then makes its own slot
   and certificate.

Every new device triggers a security notice on all the others.

### 11.3 Login and password

- E2EE accounts log in with a key derived on the client. `POST
  /api/v1/auth/prelogin {username}` returns the KDF version and salt. For
  unknown usernames it returns a stable made-up salt,
  `HMAC(server secret, username)`, so usernames don't leak. The client
  computes Argon2id into 64 bytes. The first half, through HKDF, is the
  *auth key*: it's sent to the server, which stores an Argon2id hash of it
  like a password hash. The second half derives the password-slot key, which
  never leaves the client.
- The old login form returns `e2ee_client_required` for these accounts.
- A password change sends a new verifier and a new password slot in one
  compare-and-swap transaction.
- Two-password mode (today's `password_mode = 'separate'`): the login
  password stays server-side as now, and only the encryption password goes
  through the client.
- The password slot can be turned off ("Only my devices and recovery key can
  open my files"). That removes offline guessing from a stolen database, but
  opening files in a new browser then needs device approval.
- SSO accounts (#54) have no password. They use devices and the recovery key,
  or a separate encryption password.

### 11.4 Organisation recovery (escrow)

Off by default and separate from everything above.

- An admin turns it on by entering an escrow public key made offline with
  `irondrive escrow keygen`. The private key never touches the server (keep
  it printed, in a password manager or in an HSM).
- Before a user turns on E2EE, the setup screen says "Your organisation can
  recover your files" and shows the escrow key's safety code. Clients pin it
  and warn if it changes.
- The client seals the ARK to the escrow key (slot kind `org`), and the audit
  log records it.
- To recover, the user's new device registers as pending. The admin runs
  `irondrive escrow recover` on their own machine with the escrow private key.
  It opens the slot and approves the device the same way as §11.2 step 3.
  The server records an audit entry and the user gets a security notice.
- Whoever has the escrow private key can read every enrolled user's files.
  The setup screen says so.
- Turning it on later never enrols existing accounts silently. They're asked.

### 11.5 Losing everything

When no slot can be opened, the account can start over: a new ARK and keys,
with no continuity signature, so others see *Changed*. Nothing old is
deleted. The old slots stay, so finding the recovery key later still works
through "Recover old files". The old personal E2EE data stays stored, listed
as "Locked files (from before …)", counts toward quota, and is only deleted
if the user deletes it explicitly. Members of shared spaces re-add the user
after comparing safety codes. An admin password reset restores sign-in only.

## 12. Web client, desktop and mobile

**The web app comes from the server.** A malicious or compromised server can
serve JavaScript that sends keys away, and no browser mechanism prevents
that. What we do about it:

- The CSP stays `script-src 'self'`, adds `'wasm-unsafe-eval'` for the WASM
  module and `require-trusted-types-for 'script'`, and still allows no inline
  script.
- Reproducible web builds, with the bundle hashes in each release's notes, so
  anyone can check what their server serves.
- The desktop app ships the same web UI inside a signed installer, so the code
  doesn't come from the server.
- The UI says plainly: "In a browser you're trusting this server's code. For
  the strongest protection use the desktop app."

**XSS means key theft, so decrypted content never runs in the app's origin.**
Previews open in a sandboxed iframe with an opaque origin and no scripts.
HTML and SVG are always downloads. Names are inserted as text only.

**Key storage in the browser:**

- The ARK lives in a dedicated Worker, never on `window`. It's cleared on
  lock, sign-out and idle timeout.
- "Trust this browser" makes the browser a device. Its X25519 key is a
  non-extractable WebCrypto key in IndexedDB, so code can use it while the
  page is open but can't copy it elsewhere. A WASM fallback keeps the key
  wrapped by a non-extractable AES key.
- Without "trust", nothing persists.

**Large files:** encryption streams from `File.stream()` into the chunked
upload. Downloads stream through a Service Worker into the browser's download
(or the File System Access API), so memory stays flat.

**Front-end work:** today's pages are server-rendered with htmx. E2EE spaces
need a client-rendered file browser, because names are decrypted in the
browser. This is the biggest single piece of work.

**Desktop and mobile** use the crate natively. Device keys go in the OS key
store: Keychain (with a Secure Enclave-wrapped key where available), Android
Keystore/StrongBox, Windows DPAPI, or Linux Secret Service. On Linux, a 0600
file is a fallback with a warning. Local caches (name index, thumbnails, keys)
are encrypted under a device-local key. Code comes from signed installers and
updates.

## 13. Share links (#46)

- URL: `https://host/s/<link_id>#<secret>`. The link ID is 16 random bytes;
  the secret is 32 bytes, base64url, after `#`, which browsers never send.
- Optional password: `pw = Argon2id(password, link salt)`. Link key
  `LK = HKDF(secret ‖ pw, "irondrive/v1/link/key")`. Access token
  `AT = HKDF(secret ‖ pw, "irondrive/v1/link/access")`.
- The server stores `SHA-256(AT)` and checks it on every request, with #87
  rate limits. It never sees the secret, so it can enforce expiry, download
  limits and revocation but can't open the link. A password therefore can't
  be guessed offline without the database.
- Two kinds:
  - **Snapshot:** the version keys of a file, or of every file in a folder,
    at creation time. Later changes aren't visible.
  - **Live:** the current file key or folder key version wrapped under `LK`.
    New versions and new children are visible.
- Live links keep working through rotation. The link secret is also stored
  wrapped under the space root key, so a member who re-keys a node on a
  linked path adds a wrap of the new key version for the link (§10.1).
  Members can also copy the link again later.
- Links point at entry IDs (#97), so moves and renames keep them working.
  Trashing the target or an ancestor suspends the link; restoring re-enables
  it.
- Revoking or expiring a link deletes its wrapped keys and stored secret. The
  link row stays as a tombstone for the audit log. Data is never touched.
- The download page is served by the server. It reads the fragment, derives
  keys in a Worker, fetches ciphertext with `AT`, and streams plaintext to
  disk. Folder links decrypt the listing the same way. The §12 caveat
  applies, and a link is only as private as wherever the URL is pasted.

Links in server-encrypted spaces work as #46 already plans. Nothing here
changes them.

## 14. Data safety without keys

| Feature | E2EE spaces |
|---|---|
| Upload check | `Content-Digest` SHA-256 and the header checks of §5.5 |
| #99 fingerprint | Ciphertext SHA-256. The etag is the version ID |
| Quota | Ciphertext bytes, reserved from the declared size at upload start |
| Trash | `deleted_at` as today; purge after retention. Restoring into a folder with the same name gives `409`, and the client renames |
| Versions (#52) | Retention by count and age on the server. Restore = new version reusing the blob (§7.3) |
| Conflicts (#99) | Stored as conflict versions, never discarded (§7.2) |
| Integrity scan | Rehash blobs against stored hashes. Reports, never deletes (rule 6) |
| GC | storage-safety §6 unchanged. Key versions follow the same rules (§10.2) |
| Backup verify (storage-safety §3.4) | Ciphertext hashes, header parse, key chain rows present. "Check my backup" in a client decrypts a sample |
| Older database restored over newer blobs | Newer blobs are reported, never deleted. Their headers carry the key chain and metadata, so a client with the space keys can attach them again ("Files found in storage") |
| Admin | Sees sizes and members, can move a space to the trash (grace period), can't read |

**Keyring objects.** Whenever epochs, envelopes, slots or public bundles
change, the server writes an immutable `keyring/<owner>/<seq>` object to the
blob store: a copy of those rows, containing no secrets. Old ones are released
through GC. With them, a blob store whose database is entirely lost, plus a
user's recovery key or device, is enough to get files back.

**A restorable backup contains:**

- the database: accounts, public bundles, slots, recovery rows, devices
  (public keys and certificates), spaces, epochs, envelopes, group keys,
  entries (encrypted names, name MACs), versions (wraps, metadata, hashes,
  signatures), node keys and links;
- the blob store: file blobs, thumbnails and keyring objects.

No backup contains passwords, recovery keys, device private keys, link
secrets or plaintext. That's by design. After a restore, people open their
files with their password, recovery key, or any device whose slot is in the
restored database. Devices added after the backup need approval again.

## 15. Migration

- **Prerequisite.** E2EE spaces use the entries/versions/blobs model of
  storage-safety §6 from the start. Existing spaces keep the path layout until
  #45 migrates them. Shipping E2EE changes no existing data.
- **Turning on E2EE for an account** creates its keys and slots and, in
  single-password mode, switches login to the client-derived key (§11.3). The
  personal library and spaces stay as they are.
- **New E2EE spaces and an E2EE personal library** can be created from then
  on.
- **Converting an existing space or library** (storage-safety §5.10):
  1. The space enters `converting`. New uploads are E2EE right away.
  2. A client walks the tree. For each file it downloads (the server
     decrypts), encrypts, and uploads as a new version of the same entry, and
     sets `enc_name`/`name_mac` on each entry. Progress is "which entries
     have an E2EE current version", so it resumes anywhere.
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
- The UI is honest about the limit: what the server saw before conversion
  remains in older database and file backups until they age out. Conversion
  protects from then on.
- **Converting back** (E2EE → server-encrypted) is the same in reverse. A
  client uploads each file's plaintext, which the server encrypts as a new
  version. It needs a member with keys.
- The `failsafe_user` and `pure_user` tiers stay. E2EE becomes the
  recommended choice for "Maximum", and the tier texts say what the server can
  see in each.

## 16. Search, previews, WebDAV, zip (#51, #82, #53)

- **Search:** no server index for E2EE spaces. The desktop app keeps an
  encrypted local index of names (and content, if enabled). The web app
  searches names it has decrypted, and can build an in-memory name index of a
  space from the change feed.
- **Thumbnails and previews:** generated on the uploading client and stored
  as a small `IDE1` blob attached to the version, with its own key wrapped by
  the version key. The server never generates them. Previews render on the
  client in a sandbox.
- **WebDAV:** E2EE spaces aren't offered. The desktop app could later serve
  them over local WebDAV.
- **Zip and folder copy:** done on the client. Zip streams in a Worker. Copy
  reuses blobs (§7.3).

## 17. API and storage changes, semver and #45

**New tables** (additive migrations): `e2ee_accounts` (public bundles by
key version, encrypted private bundle), `e2ee_slots`, `recovery_keys` columns
`public_key` and `signing_public_key` (plus an `AFTER DELETE ON users` trigger
for `owner_type = 'e2ee_account'`), `device_keys` (on #100's devices),
`e2ee_pins`, `space_epochs`, `e2ee_envelopes` (a new table, so the
`space_key_envelopes` key doesn't change), `group_epochs`, `node_keys`,
storage-safety §6 `entries`/`versions`/`blobs` with the E2EE columns
(`enc_name`, `name_mac`, key references, `version_key_wrap`, `enc_meta`,
`author_sig`, `state`, `source_version_id`), `link_keys`, and
`rotation_sessions`.

**Endpoints** (sketch; final names in each slice):

- `GET /api/v1/capabilities` → `e2ee: {version: 1, formats: ["IDE1"]}`.
- Account: `POST /api/v1/auth/prelogin`, `GET/POST /api/v1/e2ee/account`,
  `POST/DELETE /api/v1/e2ee/slots[/<id>]`, `POST /api/v1/e2ee/account/rotate`,
  `GET /api/v1/users/<id>/keys` (bundles and continuity signatures).
- Devices (#100): `POST /api/v1/devices`, pairing
  `POST /api/v1/devices/<id>/{commit,nonce,reveal,approve}`,
  `DELETE /api/v1/devices/<id>`.
- Spaces: `POST /api/v1/spaces` with `encryption_mode: "e2ee"`, genesis and
  envelopes; `GET /api/v1/spaces/<id>/keys?since=`;
  `POST /api/v1/spaces/<id>/epochs`; grants with envelopes.
- Entries (#97 ID routes): children listing, create, `PATCH` (rename/move
  with new `enc_name`/`name_mac`/wraps, `If-Match`), trash.
- Versions: start, chunk upload (#110), commit (`If-Match`,
  `Content-Digest`), `GET …/blob` with `Range`.
- Links (#46): create with wraps, `GET /s/<id>` page, content with the access
  token.

**Compatibility.** Every new feature sits behind the `e2ee` capability. Old
clients still work everywhere except inside E2EE spaces, where path routes
answer `409 e2ee_space` and entry JSON has `name: null` and an `enc_name`.
Only accounts that turned on E2EE use the new login.

**Semver.** E2EE itself is additive and can ship as semver-minor releases
after 1.0, *if* the 1.0 contract (#45) already allows it. So the following
should go into #45 before 1.0, as documentation and small checks with no new
features:

1. Entries may be encrypted: `name` can be `null`, and `enc_name` and key
   references may appear. Clients must not assume a name.
2. Path routes may answer `409 e2ee_space`. Writes may require `If-Match`
   (`428`).
3. A format registry for stored blobs (`ID\x01`, `ID\x02`, `IDE1`) with the
   rule that readers reject unknown versions and nothing rewrites a blob in
   place.
4. Capabilities as the way new features are announced, so clients check for a
   feature instead of a version number.

Migrating existing spaces to the blob layout (storage-safety §6) is the #45
on-disk change. It's semver-major if it lands after 1.0. E2EE doesn't need it
to land first.

## 18. User experience

Words used in the UI: *recovery key*, *devices*, *safety code*, *locked*.
No algorithm names.

- **Turning it on** (Settings → Security → End-to-end encryption):
  1. Three lines on what changes ("the server can't read these files; if you
     lose every way in, nobody can").
  2. Choose a password, or keep using the login password.
  3. Choose how to get back in. "Recovery key" is preselected; other options
     are "Another device", "My organisation" (only if enabled) and "No
     recovery" (a checkbox: "I understand that if I lose my password and
     devices, nobody can open my files", recorded and shown in settings).
     This is asked once. Recovery can be added later at any time.
  4. The recovery key page from #118: print or write it down, then type back
     two groups.
  5. "Trust this browser?"
- **New device:** sign in → "Approve this device from another device"
  with 6 digits or a QR code → on the other device, a banner "New sign-in:
  Desktop on Linux. Approve?" with the same digits → done. Below that,
  "Use recovery key instead".
- **Sharing:** add a member by name. Next to them: *Verified*, *Known*, *New*
  (with "Compare safety codes"), or *Changed* (blocks until confirmed, with a
  short explanation). Removing a member says "They keep what they already
  had. New files are protected from now on."
- **Forgot password:** "Use recovery key" → key → new password → the device
  list, to review.
- **Lost everything:** "Start over" explains that old files stay locked and
  are never deleted automatically, and that they open again if the recovery
  key turns up.
- **Converting a space:** progress bar, can be paused or closed and resumed.
  "Confirm" lists what will happen, including the note about older backups.

## 19. Rollout and tests

Each slice is one or a few reviewable PRs, in this order. Nothing ships to
users before slice 6. The UI labels E2EE as *beta* until slice 13 is done.

| # | Slice | Contents |
|---|---|---|
| 1 | Crypto crate | `IDE1`, wraps, envelopes, slots, recovery v2, safety codes, metadata. Test vectors and fuzz targets. No server wiring |
| 2 | WASM build | Bindings, browser test run of the same vectors in CI |
| 3 | Storage model | storage-safety §6 tables and blob store trait for new spaces. Shared with #52/#85 |
| 4 | Accounts | Turning on E2EE, prelogin, client-derived login, slots, recovery v2 (#118 UI), "no recovery" record |
| 5 | Devices | #100 tokens with device keys, pairing, certificates, revoke |
| 6 | E2EE spaces and library | Create, list, upload/download, §5.5 checks, mandatory `If-Match`, conflict versions, quota, trash, integrity scan, change feed items |
| 7 | Web client | Client-rendered browser for E2EE spaces, Worker, streaming, CSP changes |
| 8 | Members and groups | Signed envelopes and grants, pending grants, safety codes and pins, group keys |
| 9 | Rotation | Epochs, freshness rule, removal, rotation sessions, "secure my account", full re-encryption |
| 10 | Share links | #46 for E2EE spaces |
| 11 | Conversion | To and from E2EE, confirm and abandon |
| 12 | Client thumbnails and name search | #82 and #51 on the client |
| 13 | Organisation recovery | Escrow settings and the offline tool. Then an outside review before dropping *beta* |

**Tests:**

- **Test vectors** (JSON in the repo) for every construction: header,
  chunks, wraps, envelopes, slots, recovery v2, safety codes, pairing codes,
  name MACs, metadata. Native and WASM builds must produce and accept exactly
  the same bytes.
- **Negative vectors:** a flipped bit in each header field, a chunk swapped
  from another file or version, reordered, dropped or extra chunks, a missing
  last chunk, a wrong commitment, a wrap moved to another node, an envelope
  with a bad or unknown signature, unknown version/AEAD/flags/KEM.
- **Property tests:** round trips across random sizes around chunk
  boundaries (0, 1, 2^s−1, 2^s, 2^s+1, …) and all allowed chunk shifts.
- **Cross-client:** CI encrypts with the native crate and decrypts in a
  headless browser, and the other way round.
- **Fuzzing:** `cargo fuzz` targets for the header parser, chunk reader, key
  chain, envelope, slot, recovery key and metadata parsers. The server parses
  untrusted headers, so its checker is fuzzed too.
- **Server tests (no keys):** digest mismatch refused; stale key refused;
  `If-Match` mismatch stored as a conflict; missing `If-Match` → `428`; quota
  counted in ciphertext; integrity scan finds a flipped bit and deletes
  nothing; restoring an older database reports newer blobs and deletes none;
  a rotation without an owner envelope refused; deleting the last slot
  refused; link revoke removes only link rows; an abandoned rotation session
  changes nothing.
- **Fault injection:** crash between blob write and commit, mid-rotation and
  mid-conversion. In every case, every file still opens afterwards.
- **Format freeze:** after slice 1 is merged, any byte change to a format
  needs a new version number and new vectors. Old vectors stay forever.

## 20. Requirements check (storage-safety §5)

| Requirement | Where |
|---|---|
| 1. Recovery chosen once; explicit "no recovery"; never delete undecryptable files | §11, §18, §11.5 |
| 2. Account key wrapped per device, password and recovery key; device approval; revoking removes a wrap and token | §4.1, §11.2, §7.5, §10.4 |
| 3. Per-file-version keys, wrapped key in blob header and database | §4.3, §5.2 |
| 4. Ciphertext hashes; AEAD binds file ID, version and chunk index | §5.3, §5.5, §14 |
| 5. Atomic writes, mandatory `If-Match`, conflicts kept | §7.1, §7.2 |
| 6. Rotation by key versions, nothing stranded | §4.4, §10 |
| 7. Client-side sealing, owner always has an envelope | §8 |
| 8. Share links: fragment key, entry IDs, trash suspends, revoke never touches data, Argon2id link password, #87 | §13 |
| 9. Backups are the same blobs and rows; hashes verified; client-side check | §14 |
| 10. Opt-in, reversible until confirmed | §15 |

## 21. Questions to settle before slice 1

1. **Should E2EE work in the browser at all, or only in the apps?** The
   browser is how most people use IronDrive, but there the server delivers
   the code. *Proposal:* allow it, with the warning from §12, and recommend
   the desktop app for the strongest protection.
2. **Password unlock on by default?** It lets you open files in any browser
   with your password, but someone who steals the database can try to guess
   that password offline. *Proposal:* on by default with a minimum password
   strength, and a setting to switch it off.
3. **Must everyone pick a recovery path, with "no recovery" only after an
   explicit warning?** *Proposal:* yes, with the recovery key preselected.
4. **Organisation recovery (an admin can recover files)?** Useful for
   companies; it means the holder of that key can read everything.
   *Proposal:* keep it in the design, build it last, off by default, and
   never enrol existing users silently.
5. **Is it acceptable that the server still sees file sizes and folder
   structure (but not names)?** Hiding them would break trash, moves, quota
   and sync. *Proposal:* yes. Size padding can come later as an option.
6. **No server search, thumbnails or WebDAV for E2EE spaces.** *Proposal:*
   accept. Search and thumbnails happen on the user's devices.
7. **Removing a member protects new files only.** Old files stay readable to
   whoever already had them, unless someone runs "Re-encrypt everything".
   *Proposal:* lazy by default, with the re-encrypt button for suspected
   leaks.
8. **Put the small contract items from §17 into 1.0 (#45),** so E2EE can come
   later without a breaking release? *Proposal:* yes. E2EE itself ships after
   1.0, marked beta.
9. **Post-quantum.** Envelopes and slots use X25519, which a future quantum
   computer could break for data recorded today. File contents (AES-256) are
   fine. *Proposal:* start with X25519 and keep a KEM ID in every sealed
   object. Add a hybrid (X25519 + ML-KEM) before leaving beta if the Rust and
   WASM libraries are mature by then.
10. **An outside security review** of the crate and formats before E2EE leaves
    beta. *Proposal:* yes, at least one review. It needs a budget decision.
11. **Allow converting existing spaces, or only new E2EE spaces?**
    *Proposal:* allow conversion, with the clear note that older backups still
    hold what the server saw before.
