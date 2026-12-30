<p align="center"><img src="docs/brand/banner.png" alt="IronDrive: self-hosted, encrypted file storage" width="720"></p>

# IronDrive

Self-hosted encrypted file storage in Rust.

IronDrive is a web app that gives you personal libraries, shared spaces, groups, and encrypted-at-rest file handling with integrity checks.

## What Works Today

- Auth and sessions
  - Register, login, logout, with login rate limiting
  - Session token model with hashed token storage
  - Setup gating for first login
- Personal libraries
  - One library per user
  - Browse, upload, download, mkdir, rename/move, delete
  - Chunked uploads and streaming, resumable downloads for files of any size
  - Download folders or several items as a zip
  - Trash with Undo (items are removed for good after a retention period)
- Encryption
  - Encrypted at rest with integrity checks
  - Encryption tiers: `server`, `failsafe_user` and `pure_user`, with one or two passwords
  - Lock/unlock, password changes re-wrap keys, admin-triggered recovery for failsafe users
- Spaces
  - Space CRUD
  - Access control for users and groups (`read`, `write`, `admin`)
  - Members-only (keys sealed to each member) and password-protected spaces
  - File operation parity with personal libraries, in the API and the pages
- Groups
  - Group CRUD
  - Membership and role management
- Storage limits
  - Per-user quotas enforced on every write path, including in-progress uploads
  - Storage page showing what uses your space
- Admin
  - Users, quotas, enable/disable, integrity scans
- Integrity and background services
  - File hash checks, integrity events and notifications
  - Background workers for integrity scan, expired sessions, chunk and trash cleanup
- Frontend
  - Server-rendered pages with Tera + HTMX
  - CSRF protection for state-changing actions

## Not Done Yet

- Share links for people without an account ([#46](https://github.com/IvanCampos11/IronDrive/issues/46)).
- Raising a tier or space protection re-wraps keys but doesn't re-encrypt files with a new data key ([#47](https://github.com/IvanCampos11/IronDrive/issues/47)).
- Group-owned spaces don't count toward any quota ([#48](https://github.com/IvanCampos11/IronDrive/issues/48)).
- End-to-end encryption is unfinished and off by default, so encryption normally happens on the server. Setting `IRONDRIVE_E2EE_DEV=1` turns on what exists so far, for testing only ([#44](https://github.com/IvanCampos11/IronDrive/issues/44)).

The roadmap lives in [GitHub issues](https://github.com/IvanCampos11/IronDrive/issues), labelled by the version bump each change needs.

## Quick Start

### Docker (recommended)

Releases are published as a `linux/amd64` image at `ghcr.io/ivancampos11/irondrive`
(`:latest` for the newest stable release, `:edge` for pre-releases, or a version like `:0.8`).

```bash
curl -O https://raw.githubusercontent.com/IvanCampos11/IronDrive/main/docker-compose.yml
echo "IRONDRIVE_SECRET_KEY=$(openssl rand -base64 32)" > .env
docker compose up -d
```

Then open `http://localhost:8000`. Back up `.env` (see the security note below).

### From source

#### Requirements

- Rust (stable)
- OpenSSL (for generating a secret key)

#### Setup

```bash
git clone https://github.com/IvanCampos11/IronDrive.git
cd IronDrive
cp .env.example .env

# Required: root secret for server-managed encryption key material.
echo "IRONDRIVE_SECRET_KEY=$(openssl rand -base64 32)" >> .env

# Start the app
cargo run
```

Then open `http://localhost:8000`.

First boot will:

1. Create data directories.
2. Initialize SQLite and run migrations.
3. Bootstrap/load encryption key state.
4. Start background workers.

#### Optional Dev Command

If you want Tailwind watch + server in one command:

```bash
make dev
```

Frontend notes:

- Styles are Tailwind (`static/css/input.css` → `static/css/style.css`); rebuild with `make build-css`.
- Fonts and icons are self-hosted. Icons are a subset of Material Symbols — if you use a new
  icon name in a template or script, add it to `scripts/fetch-fonts.sh` and re-run it.

## Configuration

See [.env.example](.env.example) for all settings.

Most important variables:

- `IRONDRIVE_SECRET_KEY` (required)
- `IRONDRIVE_DATA_DIR`
- `IRONDRIVE_DB_DIR`
- `IRONDRIVE_MAX_UPLOAD`
- `IRONDRIVE_DEFAULT_QUOTA`
- `IRONDRIVE_CHUNK_SIZE`
- `IRONDRIVE_INTEGRITY_SCAN_ENABLED`
- `IRONDRIVE_REGISTRATION_ENABLED`
- `IRONDRIVE_BACKUP_DIR`, `IRONDRIVE_BACKUP_KEEP`, `IRONDRIVE_BACKUP_PASSPHRASE`
- `IRONDRIVE_BACKUP_INTERVAL_HOURS` (default 24, 0 = off)
- Off-site copies: `IRONDRIVE_BACKUP_S3_BUCKET`, `IRONDRIVE_BACKUP_S3_ENDPOINT`,
  `IRONDRIVE_BACKUP_S3_REGION`, `IRONDRIVE_BACKUP_S3_PREFIX`,
  `IRONDRIVE_BACKUP_S3_ACCESS_KEY_ID`, `IRONDRIVE_BACKUP_S3_SECRET_ACCESS_KEY`,
  `IRONDRIVE_BACKUP_S3_ALLOW_HTTP`
- The bucket, interval and number kept can also be set under Admin → Backup
  settings; saved values replace the variables

Sign-ups, the storage limit for new accounts and the largest upload can also be
changed under **Admin → Settings**, without a restart. Once one is saved there,
its environment variable is no longer used.

## Security Note

`IRONDRIVE_SECRET_KEY` is the root secret for server-managed encryption state.

- If you lose it, server-managed encrypted data becomes unreadable.
- Back it up securely and separately from the server.

## Backups

IronDrive writes an encrypted snapshot of the database, which holds every
wrapped key, every `IRONDRIVE_BACKUP_INTERVAL_HOURS` (default daily), on
**Back up now** on the admin page, and on `irondrive backup`. With
`IRONDRIVE_BACKUP_S3_*` set, each archive is also uploaded to an
S3-compatible bucket. Files are already encrypted and are backed up
separately. `irondrive backup <folder>` exports a
plain copy for moving servers. See [docs/RESTORE.md](docs/RESTORE.md) for what
to back up and how to restore.

## Project Layout

```text
src/
  routes/      HTTP routes (API + pages)
  guards/      request guards (auth, setup, space permissions, csrf)
  services/    business logic
  models/      SQLx models/queries
  utils/       shared helpers
  tests/       integration tests
migrations/    SQLite schema migrations
templates/     Tera templates
static/        CSS/JS/vendor assets
data/          runtime storage (created automatically)
```

## Documentation

- Architecture and current capability map: [ARCHITECTURE.md](ARCHITECTURE.md)
- HTTP API reference (`/api/v1`, error codes): [docs/API.md](docs/API.md)
- Backups and restoring: [docs/RESTORE.md](docs/RESTORE.md)
- Prioritized backlog: [TODO.md](TODO.md)

## License

AGPL-3.0, except the end-to-end encryption crates in
[`crates/irondrive-crypto`](crates/irondrive-crypto) and
[`crates/irondrive-crypto-wasm`](crates/irondrive-crypto-wasm), which are
MIT OR Apache-2.0 so other clients can use the formats.
