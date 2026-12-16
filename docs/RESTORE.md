# Backing up and restoring IronDrive

How to back up an IronDrive server, and how to rebuild it from scratch after
losing the machine or its disk. Run through the restore once as a drill
before you need it.

## What a server is made of

| Piece | Where it lives | In a database backup? | Without it |
| --- | --- | --- | --- |
| Database | `$IRONDRIVE_DB_DIR/irondrive.db` | Yes | Nothing to restore: accounts, libraries, spaces, sharing and every wrapped key are in here. |
| Secret key | `IRONDRIVE_SECRET_KEY`, or `$IRONDRIVE_DATA_DIR/.secret_key` if it was generated | **No** | The master key can't be unwrapped. Files of *Standard* accounts and server-protected spaces are **permanently unreadable**. Accounts on *Protected*/*Maximum* protection and members-/password-protected spaces still open with their users' passwords, but admin password resets stop working. Keep a copy in a password manager. |
| Files | `$IRONDRIVE_DATA_DIR/libraries/` and `spaces/` | No | Lost files are gone. They are encrypted at rest, so any file-level backup tool (restic, borg, rsync to another disk) can copy them without exposing contents. |
| Backup passphrase | `IRONDRIVE_BACKUP_PASSPHRASE`, if you set one | No | Archives made with it can't be decrypted. |
| Configuration | Your `.env` / compose file | No | Recreate from `.env.example`. |

`data/.chunks/` holds uploads in progress and doesn't need backing up.

## Taking backups

### Database backups

Each backup is a consistent snapshot of the database (`VACUUM INTO`, safe
while the server runs), checked with `PRAGMA integrity_check`, then encrypted
into `irondrive-YYYYMMDD-HHMMSS.db.enc` in `IRONDRIVE_BACKUP_DIR` (default
`$IRONDRIVE_DB_DIR/backups`). The newest `IRONDRIVE_BACKUP_KEEP` (default 7)
are kept.

- **Admin page → Backups → Back up now**, which also shows the last backup's
  time and result.
- **`irondrive backup`** on the command line, for example from cron:
  `docker exec irondrive irondrive backup`.

Archives are encrypted with a key derived from `IRONDRIVE_SECRET_KEY`, or with
`IRONDRIVE_BACKUP_PASSPHRASE` when it is set. A passphrase makes an archive
independent of the secret key: useful if the archives are stored with
someone who must not be able to combine them with the secret key, but it is
one more secret to keep.

The default folder is on the same disk as the database. Copy archives
somewhere else (they are safe to store anywhere), or point
`IRONDRIVE_BACKUP_DIR` at another disk.

### Full export

`irondrive backup <folder>` writes a **plain, unencrypted** copy to a new or
empty folder, laid out like the container volumes:

```text
<folder>/db/irondrive.db
<folder>/data/libraries/…     with --with-files
<folder>/data/spaces/…        with --with-files
<folder>/data/.secret_key     with --with-secret-key
```

With `--with-files` the files are copied before the database snapshot, so
every copied library and space has its key in the snapshot. With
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

### Before upgrades

When a new version has database migrations to apply, IronDrive first writes
`pre-upgrade-<from>-to-<to>-YYYYMMDD-HHMMSS.db` to `IRONDRIVE_BACKUP_DIR`
(plain, like `irondrive.db`; newest 5 kept). If that fails, startup stops
before anything is migrated. `IRONDRIVE_SKIP_UPGRADE_BACKUP=true` skips it.

To roll back an upgrade: stop the server, replace `irondrive.db` with the
pre-upgrade file (delete `irondrive.db-wal` and `irondrive.db-shm`), and
start the previous image tag.

## Restoring from scratch

1. **Get the pieces:** the newest database archive (or export), the secret
   key, the backup passphrase if archives use one, and your file backup.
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
   cp -a /path/to/file-backup/libraries /path/to/file-backup/spaces data/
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
7. Users on Protected/Maximum protection sign in with their own passwords as
   before. Anything done after the database backup (new accounts, new
   libraries or spaces, sharing changes) is missing.

Off-site copies of the files themselves (S3-compatible storage) are tracked
separately and not part of database backups.

## Drill log

| Date | Backup used | Result | Notes |
| --- | --- | --- | --- |
| | | | |
