# Backing up and restoring IronDrive

How to back up an IronDrive server, and how to rebuild it from scratch after
losing the machine or its disk. Run through the restore once as a drill
before you need it.

## What a server is made of

| Piece | Where it lives | In a database backup? | Without it |
| --- | --- | --- | --- |
| Database | `$IRONDRIVE_DB_DIR/irondrive.db` | Yes | Nothing to restore: accounts, libraries, spaces, sharing and every wrapped key are in here. |
| Secret key | `IRONDRIVE_SECRET_KEY`, or `$IRONDRIVE_DATA_DIR/.secret_key` if it was generated | **No** | The master key can't be unwrapped. Files of *Standard* accounts and server-protected spaces are **permanently unreadable**. Accounts on *Protected*/*Maximum* protection and members-/password-protected spaces still open with their users' passwords, but admin password resets stop working. Keep a copy in a password manager. |
| Files | `$IRONDRIVE_DATA_DIR/libraries/`, `spaces/` and `blobs/` | No | Lost files are gone. They are encrypted at rest, so any file-level backup tool (restic, borg, rsync to another disk) can copy them without exposing contents. `blobs/` holds end-to-end encrypted files and their accounts' keyring objects (beta). |
| Backup passphrase | `IRONDRIVE_BACKUP_PASSPHRASE`, if you set one | No | Archives made with it can't be decrypted. |
| Configuration | Your `.env` / compose file | No | Recreate from `.env.example`. |

`data/.chunks/` holds uploads in progress and doesn't need backing up.

## Taking backups

### Database backups

Each backup is a consistent snapshot of the database (`VACUUM INTO`, safe
while the server runs), checked with `PRAGMA integrity_check`, then encrypted
into `irondrive-YYYYMMDD-HHMMSS.db.enc` in `IRONDRIVE_BACKUP_DIR` (default
`$IRONDRIVE_DB_DIR/backups`). The newest `IRONDRIVE_BACKUP_KEEP` (default 7)
are kept. The interval and the number kept can also be set under **Admin →
Backup settings**; saved values replace the two variables without a restart.

- **On a schedule**, every `IRONDRIVE_BACKUP_INTERVAL_HOURS` (default 24;
  `0` turns it off). The schedule counts from the last backup, whoever
  started it, so a manual backup pushes the next scheduled one back. The
  first one runs a couple of minutes after startup if there is none yet, and
  a failed one is retried after an hour.
- **Admin page → Backups → Back up now**, which also shows the last backup's
  time and result.
- **`irondrive backup`** on the command line:
  `docker exec irondrive irondrive backup`. It exits with an error if the
  backup or its off-site upload fails.

Archives are encrypted with a key derived from `IRONDRIVE_SECRET_KEY`, or with
`IRONDRIVE_BACKUP_PASSPHRASE` when it is set. A passphrase makes an archive
independent of the secret key: useful if the archives are stored with
someone who must not be able to combine them with the secret key, but it is
one more secret to keep.

The default folder is on the same disk as the database. Copy archives
somewhere else (they are safe to store anywhere), point
`IRONDRIVE_BACKUP_DIR` at another disk, or turn on off-site copies.

### Off-site copies

With a bucket configured, every archive is uploaded right after it is
written, then the bucket folder is pruned to the newest
`IRONDRIVE_BACKUP_KEEP` archives (other objects in it are left alone). Only
the encrypted archive leaves the server; pre-upgrade snapshots and exports
are never uploaded. Any S3-compatible service works: AWS S3, Backblaze B2,
Cloudflare R2, Wasabi, MinIO, Garage.

| Variable | |
| --- | --- |
| `IRONDRIVE_BACKUP_S3_BUCKET` | Bucket name. Setting it turns off-site copies on. |
| `IRONDRIVE_BACKUP_S3_ACCESS_KEY_ID`, `IRONDRIVE_BACKUP_S3_SECRET_ACCESS_KEY` | A key allowed to put, get, list and delete objects in the bucket. Required with a bucket. |
| `IRONDRIVE_BACKUP_S3_ENDPOINT` | The service's S3 endpoint, e.g. `https://s3.eu-central-003.backblazeb2.com`. Leave unset for AWS S3. |
| `IRONDRIVE_BACKUP_S3_REGION` | Default `us-east-1`. Cloudflare R2 uses `auto`. |
| `IRONDRIVE_BACKUP_S3_PREFIX` | Folder inside the bucket, e.g. `irondrive`. |
| `IRONDRIVE_BACKUP_S3_ALLOW_HTTP` | `true` to allow an `http://` endpoint (a MinIO on the same private network). |

The bucket can also be set under **Admin → Backup settings** (your password is
needed to change it). A saved bucket replaces every variable above except
`IRONDRIVE_BACKUP_S3_ALLOW_HTTP`, which only the environment can turn on, and
applies to the next scheduled, manual or command-line backup. **Remove saved
bucket** returns to the environment. **Test connection** lists the folder, then
uploads, downloads and deletes an object of its own.

The secret access key is stored encrypted with a key derived from
`IRONDRIVE_SECRET_KEY` and is never shown again. If that key is missing or has
changed, the saved bucket can't be used: the admin page says so, and the copy
goes to the environment's bucket if there is one, otherwise it isn't made. The
local archive is written either way.

**Saved settings are inside the database you are backing up.** Write the
endpoint, region, bucket, folder and access keys down somewhere off the
server: after losing it you give them as `IRONDRIVE_BACKUP_S3_*` variables to
get an archive back. Give each server its own folder, because pruning removes
old archives in it whoever wrote them.

Custom endpoints are addressed path-style (`<endpoint>/<bucket>/<key>`).
HTTPS certificates are checked against the Mozilla root list built into
IronDrive, so a server with a private CA isn't supported.

If the upload fails, the local archive is still kept, the admin page shows
the error next to the last backup, and the next backup tries again. Use a
bucket with versioning or object lock if a stolen key must not be able to
delete old archives; IronDrive only deletes the archives beyond
`IRONDRIVE_BACKUP_KEEP`.

Archives in the bucket are as safe to store as local ones: without the
secret key (or the backup passphrase) they can't be read. Don't put
`IRONDRIVE_SECRET_KEY` in the same bucket.

### Full export

`irondrive backup <folder>` writes a **plain, unencrypted** copy to a new or
empty folder, laid out like the container volumes:

```text
<folder>/db/irondrive.db
<folder>/data/libraries/…     with --with-files
<folder>/data/spaces/…        with --with-files
<folder>/data/blobs/…         with --with-files
<folder>/data/.secret_key     with --with-secret-key
```

With `--with-files` the files are copied before the database snapshot, so
every copied library and space has its key in the snapshot, and `blobs/`
after it, so every end-to-end encrypted file the snapshot lists is copied
(the export fails otherwise). With
`--with-secret-key` the folder alone opens every Standard account's files:
store it like the secret key itself. Useful for moving servers.

```sh
docker exec irondrive irondrive backup /var/lib/irondrive/db/export --with-files
```

### Files

Back up `libraries/` and `spaces/` with your usual tool, then take a database
backup after the copy finishes, so every copied library and space has its key
in the database backup. Files uploaded after the database backup are still
readable after a restore as long as their library or space existed when the
backup was taken.

Copy `blobs/` the other way round: *after* the database backup. Blobs never
change, and one is deleted only 7 days after nothing uses it, so a copy made
after the database backup has every blob that backup refers to. A copy made
before it misses files uploaded in between. `irondrive backup <folder>
--with-files` does it in this order and fails if a blob the database uses
wasn't copied.

### File backups to the bucket

`irondrive backup files` copies the files of libraries, spaces and end-to-end
encrypted libraries to the bucket used for database backups, in the layout of
[design/file-backups.md](design/file-backups.md):

```sh
docker exec irondrive irondrive backup files
```

Restoring one is described under [Restoring a file backup
set](#restoring-a-file-backup-set). This is new: keep another copy of the
files (above) until you have tried a restore of your own.

- The first run uploads everything. Later runs upload only new and changed
  files. Each run adds a *set* (a database copy and an encrypted list of the
  files) under `<folder>/files/<instance id>/sets/`.
- Files are uploaded as they are on disk, already encrypted, under the hash of
  their contents. File and folder names are only in the encrypted list.
- Nothing is run on a schedule, and nothing in the bucket is deleted: storage
  grows with every change until retention is added.
- A run makes no set, and exits with an error, if a library or space folder is
  missing, an upload fails, an end-to-end encrypted file doesn't match the
  database, or a file is over 5 GiB.
- A damaged file is reported and not uploaded. The set keeps the last good
  copy of it, if there is one.
- Only one installation writes to a bucket folder. A restored or copied server
  is refused until you run `irondrive backup files --take-over` on it. Do that
  only when the other server is no longer running.

### Before upgrades

When a new version has database migrations to apply, IronDrive first writes
`pre-upgrade-<from>-to-<to>-YYYYMMDD-HHMMSS.db` to `IRONDRIVE_BACKUP_DIR`
(plain, like `irondrive.db`; newest 5 kept). If that fails, startup stops
before anything is migrated. `IRONDRIVE_SKIP_UPGRADE_BACKUP=true` skips it.

To roll back an upgrade: stop the server, replace `irondrive.db` with the
pre-upgrade file (delete `irondrive.db-wal` and `irondrive.db-shm`), and
start the previous image tag.

### When the database and the files don't match

At startup IronDrive compares the libraries and spaces in the database with
the folders in `data/libraries` and `data/spaces`, and refuses to start when:

- the database has none but the data folder holds some (usually the database
  volume isn't mounted, or `IRONDRIVE_DB_DIR` is wrong), or
- the database has some but none of their folders exist (usually the data
  volume isn't mounted, or `IRONDRIVE_DATA_DIR` is wrong).

Starting anyway would create a new master key and new accounts next to the
old files, and its scheduled backups would push the real database's backups
out of retention. Fix the mount and start again. If the mismatch is intended
(for example a database restored from before any library existed), set
`IRONDRIVE_SKIP_DATA_CHECK=true` for that start. A few missing folders don't
stop startup; each one is logged as an error.

The blob store (`data/blobs`) holds a marker with the server's instance ID.
IronDrive also refuses to start when the marker names another server, or
when it's missing while the database lists blobs. Blobs the database doesn't
know (for example after restoring an older database) are listed by the
integrity scan as `unknown_blob` and kept.

## Restoring a file backup set

If you used `irondrive backup files`, one command brings back the database and
the files, in place of steps 1 to 3 below. It needs the bucket, as
`IRONDRIVE_BACKUP_S3_*` variables, and the secret key (also the backup
passphrase, if the sets were made with one):

```sh
docker run --rm --env-file .env -v "$PWD":/work -w /work \
  ghcr.io/ivancampos11/irondrive:<tag> backup sets       # newest first
docker run --rm --env-file .env -v "$PWD":/work -w /work \
  ghcr.io/ivancampos11/irondrive:<tag> backup restore latest restored
```

This writes `restored/db/` and `restored/data/`. Then `chown` them as in step 3
and carry on from **Configure**.

- The folder must be new or empty. A restore that stops (network, full disk)
  keeps what it has in `restored/.restore-partial`; run the same command again
  to continue. Make sure there is room for all the files.
- Every downloaded file is checked against its hash. Files that are missing
  from the bucket or damaged there are listed, everything else is restored,
  and the command exits with an error. An older set may still have them:
  restore it into another folder with `backup restore <set> <folder>`.
- If several servers have sets in the bucket folder, name the set as
  `<instance id>/<time>`, as `backup sets` prints it.
- The bucket is only read. The restored server is refused by `backup files`
  until you run it with `--take-over`. Database backups are not held back like
  that, so see the note under **Verify** when restoring for a drill.

## Restoring from scratch

1. **Get the pieces:** the newest database archive (or export), the secret
   key, the backup passphrase if archives use one, and your file backup.
   To get an archive from the bucket, set the `IRONDRIVE_BACKUP_S3_*`
   variables for it (also when the bucket was set on the admin page: those
   settings were in the lost database) and run:
   ```sh
   irondrive backup remote                      # list archives, newest first
   irondrive backup fetch latest                # or fetch irondrive-YYYYMMDD-HHMMSS.db.enc [<dir>]
   ```
   With Docker:
   ```sh
   docker run --rm --env-file .env -v "$PWD":/work -w /work \
     ghcr.io/ivancampos11/irondrive:<tag> backup fetch latest
   ```
   Any other S3 tool works too (`aws s3 cp`, `rclone copy`, the provider's
   web console); the object is the same encrypted file.
2. **Decrypt the archive** with the key it was made with:
   ```sh
   export IRONDRIVE_SECRET_KEY='…'              # or IRONDRIVE_BACKUP_PASSPHRASE='…'
   irondrive backup decrypt irondrive-YYYYMMDD-HHMMSS.db.enc irondrive.db
   ```
   With Docker, run it from the image:
   ```sh
   docker run --rm -e IRONDRIVE_SECRET_KEY -v "$PWD":/work -w /work \
     ghcr.io/ivancampos11/irondrive:<tag> backup decrypt irondrive-YYYYMMDD-HHMMSS.db.enc irondrive.db
   ```
   It refuses to overwrite an existing file and runs `PRAGMA integrity_check`
   on the result. "wrong key" means the archive was made with a different
   secret key or passphrase. (An export's `db/irondrive.db` needs no
   decrypting.)
3. **Lay out the volumes:**
   ```sh
   mkdir -p db data
   cp irondrive.db db/irondrive.db               # no -wal/-shm files
   cp -a /path/to/file-backup/libraries /path/to/file-backup/spaces /path/to/file-backup/blobs data/
   sudo chown -R 1000:1000 db data               # PUID:PGID from your .env
   ```
4. **Configure** `.env` with the **same** `IRONDRIVE_SECRET_KEY` (or put the
   exported `.secret_key` in `data/`), and the same `IRONDRIVE_BACKUP_*`
   settings.
5. **Start the same version** that made the backup, or a newer one
   (migrations only move forward). Check the log for `Master key found in
   database — decrypting`. If startup fails while decrypting the master key,
   the secret key is wrong.
6. **Verify** before telling people it's back:
   - sign in as the admin and as a Standard user;
   - open **Files** and a space: folders and files are listed;
   - download one file from each and open it;
   - Admin → **Scan all files now**: no new alerts (missing files from a
     stale file backup show up here);
   - Admin → **Back up now** succeeds.
   A restored database brings its saved backup settings with it, and they
   replace the environment. For a drill or a copy, run it without network
   access to the bucket, or it writes to, and prunes, the real folder: open
   **Admin → Backup settings** straight after starting (the first scheduled
   backup waits about two minutes), set the hours between backups to 0 and
   remove the saved bucket.
7. Users on Protected/Maximum protection sign in with their own passwords as
   before. Anything done after the database backup (new accounts, new
   libraries or spaces, sharing changes) is missing.

Scheduled off-site copies cover the database only. Files are copied when you
run `irondrive backup files`, or with a file-level tool of your own (they are
already encrypted).

## Drill log

| Date | Backup used | Result | Notes |
| --- | --- | --- | --- |
| | | | |
