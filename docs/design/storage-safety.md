# Storage and key safety

Status: design. Covers what IronDrive guarantees about stored data today,
what is still missing, and the rules that end-to-end encryption (#44), the
S3 backend (#85), version history (#52) and share links (#46) have to keep.
Nothing here changes the on-disk format by itself; the format changes are
listed under each item and need their own design pass before code.

## 1. Rules

Every storage change is checked against these. A PR that breaks one needs to
say so and why.

1. **Acknowledged means durable.** A write is reported as done only after the
   bytes are synced, the file is renamed into place, its folder is synced, and
   any database change is committed (`synchronous=FULL`).
2. **Nothing is destroyed implicitly.** Overwriting, deleting, deleting a
   space or group, revoking a share, lowering a quota and background jobs never
   remove data without a grace period. The only immediate removal is an
   explicit "delete forever" by someone allowed to do it.
3. **Jobs only delete what they know they own.** A cleanup job deletes data
   that the database explicitly released (with a time and a reason). Something
   the job doesn't recognise is reported, never deleted. A restored database
   must not cause newer files to be swept as "unknown".
4. **Missing is not deleted.** An unmounted disk, a wrong path or an
   unreachable bucket stops the server or the job. It never causes records to
   be dropped or data to be "cleaned up".
5. **Every key has a stored copy, always.** Changing how a key is protected
   writes the new protection in the same transaction as the change, and checks
   it before the old one goes. No step may leave a key only in memory.
6. **Integrity failures are reported, never repaired by deleting.** A failed
   hash or authentication tag raises an alert and keeps the bytes.
7. **Backups are complete, checked and off-site.** Database, keys and file
   contents; read back after writing; stored somewhere a single disk or server
   loss can't reach; kept long enough that a week of bad backups can't push
   out the last good one.

## 2. Where things stand

After #103–#110 (open at the time of writing):

| Path | Behaviour | Gap |
|---|---|---|
| Upload (direct, chunked) | temp file, fsync, rename, folder fsync; old file untouched until the new one is durable | the replaced version is gone (see 3.3) |
| Chunk staging | chunks written to a temp name and published when synced (#110) | — |
| Rename / move / restore | never replaces an existing entry (#106) | — |
| Move to trash | record first, then move (#106); kept `IRONDRIVE_TRASH_RETENTION_DAYS` | purge trusts the wall clock (3.7) |
| Permanent delete, empty trash | immediate; in a space only admins, or a writer for items they trashed themselves (#113) | — |
| Space delete | kept in the trash for the retention period, restorable; group-owned spaces need the group owner or a manager (#112) | — |
| Group delete | owned spaces move to the group owner (#104) | — |
| Members-only space keys | never kept only in memory, last envelope never dropped (#103) | — |
| Secret key file | never replaced, written durably (#108) | no off-server copy is enforced (3.5) |
| DB vs data folder | startup refuses an obvious mismatch (#107) | — |
| DB backups | encrypted, read back before pruning (#109), optional bucket copy | file contents not included; keep-N retention (3.4) |
| Integrity scan | reports, never deletes | — |
| Account removal | not possible (accounts are disabled, data stays) | needs a rule before it exists (3.6) |

## 3. Gaps and proposals

### 3.1 Deleted spaces get a grace period

Today any space admin deletes every member's files at once, and every member
of an owning group is a space admin. Proposal:

- Additive migration: `spaces.deleted_at`, `spaces.deleted_by`.
- Deleting a space sets `deleted_at`; the space disappears from lists and file
  routes (one filter in `Space::find_for_user` and the guards). Files, key
  material, envelopes and grants stay.
- Settings → Trash gets "Deleted spaces" for whoever deleted it and the owner
  (or the owning group's owner); restore clears `deleted_at`.
- The trash job removes the folder and rows after the retention period.
- For group-owned spaces, deleting needs the group owner or a manager, not any
  member.

### 3.2 Who can permanently delete in a shared space

Today `write` permission can empty the whole space trash and pass
`permanent=true`. Proposal: writers can move to trash and permanently delete
items they trashed themselves; emptying the space trash and permanent deletes
of live files need `admin`. This takes something away from writers, so it is a
behaviour change to call out in the release.

### 3.3 Replacing a file keeps the old one

Uploading over an existing file (the "Replace" choice in the browser, or any
API upload to an existing path) discards the old content. Until #52, the
replaced file is moved into the trash as `name (replaced YYYY-MM-DD HH.MM)`
before the new one is renamed into place. It counts toward quota like any
trashed item. With #52 this becomes the first version-history entry instead
(see 6).

### 3.4 Backups that survive losing the server

- **File contents.** Scheduled backups cover the database only. Until #85
  lands, `docs/RESTORE.md` already explains copying `data/libraries` and
  `data/spaces` before the database backup; the admin page should show a
  warning while no file backup has been recorded. With #85, blobs in a bucket
  off the server are the file backup (bucket versioning on, see 6).
- **Archive key.** Without `IRONDRIVE_BACKUP_PASSPHRASE`, archives are
  encrypted with the server secret key, so losing the server and the key
  together makes every off-site archive useless. When a bucket is configured
  and no passphrase is set, the admin page warns and the backup status says
  which key opens the archives.
- **Retention.** Replace "keep newest N" with daily/weekly/monthly tiers
  (default 7/4/6), so a week of backups of a wrong or emptied database can't
  push out the last good one. Pruning never removes the newest archive that
  passed its read-back check.
- **Restore drill.** `irondrive backup verify [latest|<name>]` decrypts an
  archive, runs `integrity_check`, compares row counts with the live database
  and opens a sample of server-tier files with the keys from the archive.
  Scheduled monthly; result on the admin page.

### 3.5 Secret key escrow

The secret key opens the master key, which opens every `server` and
`failsafe_user` key. The admin page should show, until dismissed, "Store a
copy of IRONDRIVE_SECRET_KEY outside this server" with a way to reveal it
once (re-entering the admin password), and record the acknowledgement.

### 3.6 Removing accounts (when it is added)

An account's library is never deleted directly: it goes through the same
grace period as a deleted space, owned spaces move to a chosen account (or
the admin), and envelopes for spaces others still use are kept until another
member holds the key (rule 5).

### 3.7 Clock safety for purges

Trash purge and backup pruning compare against the wall clock. A clock that
jumps years ahead would purge everything at once. Purges stop and alert when
the clock is behind the newest `deleted_at`/backup time, or more than a day
ahead of the last recorded run.

### 3.8 Leftovers are reported, not deleted

Things that can exist on disk without a record: `.trash/<id>` folders from
before #106, `.<name>.<id>.part` files from a crash mid-upload, `.chunks`
folders without a session. The integrity scan lists them on the admin page
with size and age; the admin chooses "put back in trash" (trash items) or
"remove". Nothing removes them automatically.

## 4. Keys today

| Protection | Copies of the key that opens it | If lost |
|---|---|---|
| `server` tier, `server` space | DB (wrapped by master key) + secret key | DB backup + secret key restore it |
| `failsafe_user` | password wrap + master-key copy | admin reset recovers it (audited) |
| `pure_user` | password wrap only | gone, by design |
| `members` space | one sealed envelope per member | gone only if every envelope is (prevented by #103) |
| `password` space | password wrap in the spaces row | gone if every member forgets it |

Proposals that don't need #44:

- **Recovery key for password tiers and `password` spaces.** Optional,
  printable recovery key that wraps the private key (or the space key), stored
  as an extra wrap in `recovery_keys` (migration 016). Implemented: 28 random
  bytes + 2-byte checksum shown as 12 groups of Crockford base32; HKDF-SHA256 +
  AES-256-GCM bound to `user:<id>` / `space:<id>`; created from Settings or
  space settings, checkable, replaceable and removable; recovery sets a new
  password and rewraps in one transaction. Still open: offering it at tier
  choice and asking for an explicit "no recovery" acknowledgement.
- **Key rotation (#47)** must be resumable and per-file atomic: write the
  re-encrypted file to a temp, check it decrypts, rename it into place, then
  record progress; keep the old data key (wrapped) until every file uses the
  new one; never remove the old wrapping in the same step that adds the new.

## 5. Requirements for end-to-end encryption (#44)

The #44 design is accepted only if it meets all of these. The design itself
is `docs/design/e2ee.md`; its §20 maps each item to where it is met.

1. **Recovery is a choice the user makes, once.** Every E2EE account has at
   least one recovery path the user picked: a recovery key (as in 4), a second
   device, a trusted contact (released only after a waiting period the user
   can stop), or organisation escrow (an admin recovery public key, disclosed
   to the user and recorded in the audit log). "No recovery" needs an explicit
   acknowledgement. The server never deletes files it can't decrypt.
2. **Multiple devices.** The account key is wrapped once per device key, once
   per password and once per recovery key. Adding a device needs an existing
   device or the recovery key. Device tokens (#100) map to device wraps;
   revoking a device removes its wrap and token, not data.
3. **Key hierarchy with per-file keys.** Account key → library/space key →
   per-file-version key → content. Sharing one file, rotating a space key
   and keeping versions then rewrap small keys instead of re-encrypting
   content. The wrapped file key is stored in the blob header and in the
   database, so blobs plus the library key are enough to recover a file even
   if the database row is lost.
4. **Integrity without keys.** Clients send the ciphertext hash; the server
   checks it on upload, stores it (#99 fingerprints are ciphertext hashes for
   E2EE files) and the integrity scan keeps working without keys. Each chunk's
   AEAD binds file ID, version and chunk index as associated data, so the
   server can't swap or reorder chunks between files undetected.
5. **Same write semantics.** Atomic, durable writes (rule 1) and `If-Match`
   (#99) are mandatory for E2EE clients; a conflicting write becomes a new
   version or a conflict copy, never a silent overwrite.
6. **Rotation never strands data.** Rotating a space or library key creates a
   new key version; new writes use it; old versions stay wrapped and usable
   until no stored version references them (reference count in the database).
   Revoking a member removes their envelope and rotates for future writes; it
   doesn't delete or re-encrypt existing data.
7. **Sharing with a user** seals the space/folder key to the recipient's
   public key on the client, as members-only spaces do today on the server.
   The owner always keeps an envelope; rule 5 applies.
8. **Share links (#46)** carry the link key in the URL fragment. A link wraps
   either a snapshot (file keys at that moment) or a live folder key. Links
   point at entry IDs (#97), so moving or renaming keeps them working; moving
   to trash suspends them and restoring re-enables them. Revoking or expiring
   a link removes the link and its wrapped key only, never data. Optional link
   password wraps the link key with Argon2id. Rate limits from #87 apply.
9. **Backups of encrypted data** are the same blobs and database rows as
   today; the server can verify ciphertext hashes after a restore, and a
   client can offer "check my backup" that decrypts a sample.
10. **Migration is opt-in and reversible until confirmed.** Converting a
    library re-uploads each file client-side as a new version; the
    server-encrypted version stays as the previous version for the retention
    period, so a failed or abandoned conversion loses nothing.

## 6. S3 (#85), version history (#52) and trash together

Today the filesystem is the source of truth: a path is a file, trash is a
rename into `.trash`, and overwrite is a rename over the old file. None of
that carries over to S3 (no rename, no atomic replace, listings can lag). The
plan is to make the database the source of truth for the tree and keep
blobs immutable on every backend:

- `entries(id, parent_id, name, kind, current_version_id, deleted_at)`,
  `versions(id, entry_id, blob_id, size, hash, created_at, created_by)`,
  `blobs(id, store, key, size, hash, released_at)`. Blob keys are random IDs,
  not content hashes (no cross-user equality leak, works with per-file keys).
- **Write:** store the blob (local: temp, fsync, rename into `blobs/`; S3: PUT
  with `x-amz-checksum-sha256`), verify size and hash, then in one transaction
  add the version and point the entry at it. A crash before the commit leaves
  an unreferenced blob, which is reported, not deleted (rule 3).
- **Overwrite** adds a version (#52). Old versions are kept by policy (e.g. 30
  days and the last 10) and count toward quota.
- **Rename/move** is an update of `parent_id`/`name`: atomic, no filesystem
  races.
- **Trash** sets `deleted_at`; restore clears it. Purge sets `released_at` on
  the blobs of every version.
- **Garbage collection** deletes only blobs with `released_at` older than the
  grace period, after re-checking in the same transaction that no version
  references them. Blobs the database doesn't know are listed for the admin,
  never deleted, so restoring an older database can't wipe newer uploads.
- **Store identity.** Each store holds a marker object with the instance ID;
  a mismatch at startup refuses to start, like #107. A store's bucket,
  endpoint or prefix can't be edited to point elsewhere while it holds blobs.
- **Moving between stores** copies, reads back and verifies the hash, switches
  `blobs.store` in a transaction, and releases the old copy into the normal
  grace period.
- **Defence in depth on S3:** bucket versioning with noncurrent versions kept
  30 days, so even a bug that deletes objects is recoverable.

As built for end-to-end encrypted files (e2ee.md §7.7): `blobs` has
`released_at`/`release_reason`, a blob is released only when no version,
open upload or keyring row references it, and collection deletes it after
7 days, checking the references again in the transaction that holds the
write lock while the object is removed. A clock that's behind the newest
release or trash time stops collection and purges. The store's marker holds
the server's instance ID (`server_config.instance_id`). E2EE trash, version
and blob tables follow this section; the server-encrypted path layout is
unchanged.

The local backend uses the same `blobs/` layout, so there is one code path.
Moving existing installs from path layout to blob layout is the on-disk format
change tracked in #45 and needs its own migration design (online, resumable,
verified per file, old layout kept until the switch is confirmed).
