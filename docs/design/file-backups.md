# Off-site backup of file contents

Status: slices 1 and 2 of §9 are built (`irondrive backup files`, `sets` and
`restore`), the rest is design. Tracked in #114; storage rules in [storage-safety.md](storage-safety.md)
(§1) apply.

As built in slice 1: the writer object also holds a random stamp that changes
every run, so that two copies of a server with equal counters can't both keep
writing. A writer object that is missing (an empty folder, or another bucket)
is claimed. A library or space folder may itself be a symlink; symlinks below
it are reported.

As built in slice 2: an unfinished restore lives in `.restore-partial` inside
the destination and is moved into place at the end; `latest` there means the
set already being restored. A set name that fits the sets of more than one
server needs the `<instance>/` prefix. Free disk space isn't checked first.

Scheduled backups copy the database to the bucket, but not the files. This adds
the files of libraries, spaces and end-to-end encrypted (E2EE) libraries, in
the same bucket, incrementally.

## 1. What is on disk, and what gets uploaded

| Source | Contents | Names on disk | Upload |
| --- | --- | --- | --- |
| `data/libraries/<id>/…`, `data/spaces/<id>/…`, including `.trash/` | encrypted (`ID\x01`, `ID\x02`) | **plaintext** file and folder names | object named by hash |
| `data/blobs` file blobs | encrypted (`IDE1`) | random IDs | object named by hash |
| `data/blobs` keyring objects, `.irondrive.meta` | not encrypted | IDs | inside the encrypted manifest |
| `.part` files, `.chunks/` | unfinished writes | — | skipped |

No path is ever used as an object key. A file is stored as
`objects/<aa>/<sha256 of the bytes on disk>`, and the mapping from paths to
objects is in a **manifest** encrypted like a database archive (`IDBK`).

The files are not encrypted a second time. A file under `libraries/` or
`spaces/` that lacks an IronDrive header or fails its trailing hash is not
uploaded: it is reported, and the manifest keeps pointing at the last good copy
of that path, if there is one. Symlinks are not followed.

**What the bucket provider can see:** the number and size of objects (close to
plaintext sizes), when they appear and disappear, the instance ID, and the
IronDrive and `IDE1` headers (IDs and wrapped keys, for E2EE files). It can't
see names, the folder tree, or contents.

### Keys needed to restore

| To open | Needs |
| --- | --- |
| The bucket | endpoint, bucket, folder, access key |
| Manifest and database | backup passphrase if set, otherwise `IRONDRIVE_SECRET_KEY` |
| Standard accounts and server-protected spaces | `IRONDRIVE_SECRET_KEY`, even when a passphrase is set |
| Protected and Maximum accounts, members and password spaces | the users' passwords or recovery keys, as today |
| E2EE libraries | the user's password, recovery key or device |

Changing the passphrase applies to new manifests and database copies. Older
sets still need the old one until they age out. File objects are unaffected.

## 2. Layout in the bucket

```text
<folder>/irondrive-YYYYMMDD-HHMMSS.db.enc     database backups, unchanged
<folder>/files/<instance_id>/writer           which installation writes here
<folder>/files/<instance_id>/objects/<aa>/<sha256>
<folder>/files/<instance_id>/sets/<time>/db.enc
<folder>/files/<instance_id>/sets/<time>/manifest.enc
```

A **set** is one restorable point in time. It carries its own database copy, so
database-only retention can't remove half of it. It exists once
`manifest.enc` is uploaded, which happens last.

Each server has its own `instance_id` prefix, and objects are not shared
between instances. A restored copy or a test clone has the *same* instance ID,
so the ID alone isn't enough: a random writer ID is also kept in the data folder
and in the `writer` object, with a counter that goes up with each set and is
also recorded in the database (to catch a clone of the whole volume). If either
differs, the server uploads and deletes nothing until the admin takes the folder
over (after a real restore).

## 3. Making a set

1. Check the source: the data check of #107 passes, every library and space in
   the database has its folder, and the blob store's marker names this server.
2. Walk `libraries/` and `spaces/`. Upload objects the bucket doesn't have.
3. Snapshot the database.
4. Upload the blobs the **snapshot** lists as not released, and take the keyring
   objects and `.meta` files into the manifest.
5. Walk the server-tier folders again and upload what changed.
6. Upload `db.enc`, then `manifest.enc`.

Consistency:

- Files before the database for server-encrypted data (every file's key is per
  library or space, so it is in the snapshot). Database before blobs for E2EE
  (blobs never change and outlive a release by 7 days). This is the order
  `irondrive backup --with-files` uses.
- Files are replaced by rename, never rewritten. Hashing and uploading use the
  same open file handle, so an object always matches its name.
- The manifest is the union of both walks, the later one winning per path. A
  file renamed or trashed during a run can appear under both paths; a restore
  then has a duplicate, not a loss. A file moved repeatedly during both walks
  can be missed until the next run.
- The server-tier tree is not a point-in-time snapshot. Trash records and
  folders can disagree by whatever changed during the run; the integrity scan
  lists that after a restore.
- A blob the snapshot needs that is missing or has the wrong hash fails the set.

**Incremental:** a local table maps path → (size, mtime, inode, SHA-256), so
unchanged files are only `stat`ed. Objects already in the bucket are skipped,
which also makes renames free and an interrupted first upload resumable. The
table is a cache: losing it costs a rehash. Once a month every file is rehashed
regardless.

## 4. Never deleting from a bad source

Missing is not deleted (rule 4). A missing or empty file never deletes anything
in the bucket directly; it can only be absent from a new set, while older sets
still list it.

- **Failed** (no manifest, nothing pruned): a source check fails, a folder or
  file can't be read, an upload fails, or a required blob is missing.
- **Suspect** (manifest uploaded, nothing pruned until the admin accepts it):
  files or bytes fell by more than 20% since the last good set, or a library or
  space that had files now has none and still exists.

**Retention.** Good sets are kept as 7 daily, 4 weekly and 6 monthly, matching
the tiers in storage-safety §3.4; suspect sets don't fill a slot. The newest good set and the newest verified set
(§6) are never removed. A deleted or replaced file therefore stays in the bucket
for as long as a kept set lists it: up to about six months, on top of server
trash.

An object is deleted only when **all** of these hold: every kept manifest was
read and decrypted, none lists it, it has been unlisted for 30 days, the run is
good, the writer ID matches, and the clock passes storage-safety §3.7. If the
listing or any manifest fails, nothing is deleted.

The server's key can delete objects, so turn on bucket versioning (keep
noncurrent versions at least 30 days) or object lock. That covers a bug or a
stolen key.

"Delete forever" on the server doesn't reach into older sets. Say so in
`docs/RESTORE.md` and on the admin page.

## 5. Cost and size

Stored bytes ≈ live files + server trash and E2EE versions + files deleted or
replaced within retention + a small database copy and manifest per set.
Encryption overhead is negligible; there is no compression and no
deduplication between users (the same content encrypts differently).

- First run uploads everything. Later runs upload new and changed files; a
  changed file is uploaded whole.
- One `PUT` per new file, one listing per 1000 objects per run. Many small
  files cost more in requests and time than their size suggests.
- Verification downloads a sample, so providers that charge for egress charge
  for that. Archive storage classes with minimum durations or retrieval delays
  are not supported.
- Files over 5 GiB need multipart upload, which the S3 client doesn't have yet.

The admin page shows stored bytes and object count. Before turning file backup
on it shows the current size of the data to be uploaded.

## 6. Restore and verification

```sh
irondrive backup sets                                 # instances and sets, newest first
irondrive backup restore <latest|set> <empty folder>
```

`restore` needs only the bucket settings and the keys in §1. It decrypts the
manifest and database, checks the database, downloads every object, checks each
hash, and writes `db/` and `data/` in the export layout. It refuses a folder
that isn't empty, continues an interrupted download into its own partial folder,
and ends with a list of anything missing or damaged and a non-zero exit. It
never writes to the bucket. From there, `docs/RESTORE.md` continues at
"Configure". The first start of the restored server does not write to the
bucket until the admin takes the folder over (§2).

Verification, so that a restore isn't the first test:

- **Every run:** each `PUT` carries its SHA-256 for the service to check, and
  every object the manifest lists must be in the listing with the right size.
- **Monthly, or `irondrive backup verify`:** read back the newest set's manifest
  and database, check them, download a sample of objects, compare hashes and
  open a sample of Standard-tier files with keys from that database. E2EE files
  are checked by hash and header only.

## 7. Reporting

**Admin → Backups** shows, apart from the database backup:

- last good set (time, files, bytes), bytes uploaded in the last run, total
  stored;
- progress of a running upload;
- last failure and its reason; a suspect set with what shrank, and a button to
  accept it (needs the password);
- files skipped as damaged;
- last verification and result.

A warning appears on the admin overview when file backup is off with a bucket
configured, or when there has been no good set for two intervals (at least 48
hours). Command-line runs exit non-zero on failed or suspect. Logs and stored job
details hold counts and IDs, not file names.

## 8. Relation to #85

This is a copy for disaster recovery, not a storage backend: files stay on the
server. It reuses the S3 client and bucket settings (#149) but not the
`BlobStore` marker or garbage collection, whose rules are for primary data.

When #45/#85 move server-encrypted files to the blob layout, only the source
list changes, and objects keyed by content hash mean nothing is uploaded again.
If #85 puts primary blobs in a bucket, that bucket is **not** its own backup:
this feature should then copy them to a second bucket or account. That replaces
the "blobs in a bucket are the file backup" line in storage-safety §3.4.

## 9. Slices

1. Bucket layout, writer ID, manifest format, and a manual
   `irondrive backup files` that makes a set. No deletion.
2. `backup sets` and `backup restore`, with a restore test against the fake S3
   server, including the wrong-key, missing-object and tampered-object cases.
3. Multipart upload.
4. Scheduling, the source checks, suspect sets, admin page reporting.
5. `backup verify`, scheduled.
6. Retention and object deletion, last, with tests for every refusal in §4.

Restore ships before anything can delete.

## 10. Open questions

| Question | Recommendation |
| --- | --- |
| On by default when a bucket is set? | No. Turning it on can upload a lot and cost money; show the size and ask. Warn while it is off. |
| Schedule | Its own, default 24 h, starting after the database backup. |
| Encrypt file objects a second time to hide headers? | No. It costs CPU and ties every object to the backup key. |
| Require a backup passphrase? | No, but keep warning. A passphrase doesn't remove the need for the secret key. |
| Retention | 7/4/6, fixed at first. |
| Suspect threshold | 20%, not configurable at first. |
| Bandwidth limit | One upload at a time at first; add a limit setting if it affects the server. |
| Files over 5 GiB before multipart exists (slices 1–2) | Fail the set and name the limit; never record a set that silently lacks files. |
