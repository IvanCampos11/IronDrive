# IronDrive HTTP API

Reference for the JSON API under `/api/v1`. The web UI uses its own routes
(`/files/...`, `/spaces/...`) and is not covered here.

Every route mounted under `/api/v1` must be listed in this file: a test
(`api_doc_lists_every_route` in `src/tests/api_docs.rs`) fails when one is
missing. Route headings use the same path syntax as the code, e.g.
`GET /api/v1/library/list?<path>&<integrity>`.

## Conventions

- Request and response bodies are JSON unless stated otherwise. Send
  `Content-Type: application/json` where a route takes a JSON body.
- Paths inside a library or space (`path`, `old_path`, `new_path`) are
  relative, `/`-separated, without a leading slash. `""` is the root.
- Timestamps are RFC 3339 strings in UTC.
- Sizes are bytes. `size` is the plaintext size, `disk_size` the encrypted
  size on disk (what counts against quotas).
- `<_id>` in a path is a space ID; `<id>` is the ID of the resource named
  before it.

## Authentication

1. `POST /api/v1/auth/login` with `{"username", "password"}` returns a
   session `token`.
2. Send it on every other request as `Authorization: Bearer <token>`.
3. `POST /api/v1/auth/logout` ends the session.

Sessions expire (7 days by default). Apps that stay signed in, such as a
desktop or phone client, should sign in as a **device** instead: add
`"device_name"` to the login body (e.g. `"IronDrive Desktop on work-pc"`).
The token is then a device token (it starts with `idv1_`) that doesn't
expire. The user sees each device with its last-used time and can revoke it
(see [Devices](#devices)). A revoked device token gets `401 token_revoked`;
show "this device was signed out" and ask the user to sign in again.
Resetting the password (admin reset code or recovery key) revokes every
device.

Bearer requests don't need a CSRF token. (The web UI authenticates with a
session cookie and sends `X-CSRF-Token` on XHR requests; those routes are not
part of this API.)

Until the account has a library (`setup_complete: false`), only the `auth`
routes work; call `POST /api/v1/auth/setup-library` first.

Accounts on the `failsafe_user` or `pure_user` tier must be unlocked
(`POST /api/v1/auth/unlock`) before their files can be read or written;
otherwise file routes return `423 locked`. Password-protected spaces are
unlocked separately with `POST /api/v1/spaces/<_id>/unlock`.

Login, registration, unlock and reset are rate limited per client IP and
return `429 rate_limited` when the limit is hit.

## Errors

Every error response, from a handler or from the server itself (unknown route,
body too large, malformed JSON), has the same JSON body:

```json
{
  "error": {
    "code": "quota_exceeded",
    "message": "Not enough storage: this needs 12 MiB but only 3 MiB is left.",
    "details": { "needed": 12582912, "available": 3145728 }
  }
}
```

- `code` is stable and meant for programs. Match on it, not on `message`.
- `message` is human-readable and safe to show to users. Server errors
  (`500`) always return a generic message.
- `details` is present only for some codes (see below).
- `description` repeats `message`. It is deprecated and will be removed in
  the next major release.

Status codes follow these rules:

- `400`: the request is malformed (body doesn't parse, missing or mistyped
  fields, bad query string). `422`: the request parsed but a value isn't
  acceptable.
- `401` always means the session is missing or expired: log in again. A
  wrong password sent in a request body (unlock, password change, reset
  code) is `403 bad_passphrase`, so a client can re-prompt instead.
- `403` without `bad_passphrase` means you're signed in but not allowed.

| Code | Status | Meaning | `details` |
|---|---|---|---|
| `invalid_request` | 400 | The request couldn't be parsed: malformed JSON, missing or mistyped fields, bad query string. | |
| `unauthorized` | 401 | No session, or the session expired; or wrong username/password at login. | |
| `token_revoked` | 401 | The device token was revoked (from another device, or by a password reset). Sign in again. | |
| `bad_passphrase` | 403 | A password or passphrase in the request body is wrong (unlock, password change, reset code). | |
| `e2ee_client_required` | 403 | The account signs in with a key derived on the client ([End-to-end encrypted accounts](#end-to-end-encrypted-accounts-beta)): the plain-password login and password change can't be used. | |
| `precondition_failed` | 412 | `If-Match` / `If-None-Match` didn't hold: the entry changed since you saw it. See [Conditional writes](#conditional-writes). | `current_etag`, `current_id`?, `conflict_copy`? |
| `forbidden` | 403 | Signed in, but not allowed to do this. | |
| `registration_closed` | 403 | Registration is disabled on this server. | |
| `not_found` | 404 | The resource doesn't exist or isn't visible to you. | |
| `conflict` | 409 | The request conflicts with existing data (name taken, already a member...). For E2EE keys and slots: the state the client expected changed meanwhile (compare-and-swap); reload and try again. | |
| `last_slot` | 409 | The change would leave no way to open the account's files. | |
| `recovery_path_required` | 409 | The change would leave the account without a recovery path, and "no recovery" isn't recorded. | |
| `device_required` | 409 | The password slot can only be turned off once a device can open the files. | |
| `e2ee_not_set_up` | 404 | End-to-end encryption isn't on for this account. | |
| `reauth_required` | 403 | Removing another device that can open the account's E2EE files needs the password or a recovery-key proof in the body. | |
| `e2ee_space` | 409 | The ID is in an end-to-end encrypted library: use the [E2EE file routes](#end-to-end-encrypted-files-beta). | |
| `e2ee_no_library` | 404 | The account has no end-to-end encrypted library yet. | |
| `name_taken` | 409 | An E2EE entry with this name is already in the folder. | `existing_id` |
| `stale_key` | 409 | An E2EE write used a key version that isn't on the entry's current path. | |
| `in_trash` | 409 | The E2EE entry or its folder is in the trash. | |
| `chunk_differs`, `upload_incomplete` | 409 | An E2EE upload chunk was sent again with other bytes; or chunks are missing at the commit. | `missing` |
| `precondition_required` | 428 | A write to an E2EE entry needs `If-Match`. | |
| `upload_closed` | 410 | The E2EE upload was committed, cancelled or has expired. | |
| `digest_required` | 400 | An E2EE commit needs `Content-Digest: sha-256=:…:`. | |
| `cursor_expired` | 410 | A change-feed cursor can't be continued (too old, or from before a server restore). List everything again and take a new cursor. See [Change feed](#change-feed). | |
| `payload_too_large` | 413 | The body is larger than the route accepts. Use chunked upload for large files. | |
| `validation` | 422 | The request was understood but a value is not acceptable (bad name, password too short, unknown tier...). | |
| `recovery_not_available` | 422 | Recovery isn't possible for this account's encryption tier. | |
| `bad_signature`, `bad_commitment`, `invalid_key`, `unsupported_kem`, `unsupported_sig_alg`, `unsupported_format`, `malformed` | 422 | An E2EE record in the request failed its check (the codes of `irondrive-crypto`). The message names the field. | |
| `digest_mismatch`, `length_mismatch`, `invalid_layout`, `truncated`, `entry_id_mismatch`, `version_id_mismatch`, `metadata_mismatch`, `key_chain_mismatch` | 422 | An uploaded E2EE blob failed a check (see [E2EE uploads](#e2ee-uploads)). | |
| `clock_skew` | 422 | A signed E2EE record's time is more than a day away from the server's clock. | |
| `locked` | 423 | The account or space is locked; unlock it first. | |
| `rate_limited` | 429 | Too many attempts; wait and retry. | |
| `internal` | 500 | Server error. Details are only in the server log. | |
| `quota_exceeded` | 507 | Not enough storage left. | `needed`, `available` (bytes) |

Statuses Rocket raises for which there's no specific code use `client_error`
(4xx) or `internal` (5xx).

## Conditional writes

Uploads, renames, moves and deletes of files and folders accept the
standard `If-Match` and `If-None-Match` headers with the `etag` values from
listings, `info` and write responses (quoted or not; `W/` is ignored), so two
clients can't overwrite each other's changes:

- `If-Match: "<etag>"`: only if the entry is still at that etag. `If-Match: *`:
  only if something is there.
- `If-None-Match: *`: only if nothing is there yet (create, never replace).

The check and the write happen together: two writes to the same path that
both send the old etag can't both succeed. Without these headers writes are
unconditional, as before.

When the condition fails the answer is `412 precondition_failed` with
`details.current_etag` (`null` if the entry is gone) and `current_id`.
For an **upload**, the content is never thrown away and never replaces the
file: it is saved next to it as `name (conflict YYYY-MM-DD HH.MM).ext` (with a
number added if that is taken), and `details.conflict_copy` has its `path`,
`id` and `etag`. The client can keep it, rename it, or delete it. This also
applies to the last step of a chunked upload, which uses up the session.
Renames, moves and deletes have no copy; reload and retry.

Upload and rename responses include the entry's new `etag` for the next
write. Folder etags change when anything inside them changes, so
`If-Match` on a folder delete or move fails if its contents changed.

## Health

### `GET /health`

No authentication. `200` with `{"status": "ok", "version"}` while the server is up.
Not under `/api/v1`, so not checked by the route test.

## Capabilities

Clients should check here for a feature instead of comparing version
numbers. A feature is listed only when the server has it; ignore features
you don't know. Each one has a `version`, raised when it gains behaviour a
client may want to check for.

### `GET /api/v1/capabilities`

No authentication, so apps can check a server address before signing in.
`200`:

```json
{
  "server": "IronDrive",
  "version": "1.0.0",
  "api_version": 1,
  "features": {
    "stable_ids": {"version": 1},
    "conditional_writes": {"version": 1},
    "change_feed": {"version": 1, "max_limit": 1000, "max_wait_secs": 30, "retention_days": 30},
    "device_tokens": {"version": 1},
    "recovery_keys": {"version": 1},
    "chunked_uploads": {"version": 1, "chunk_size_bytes": 8388608, "max_parallel_chunks": 4, "expiry_hours": 24},
    "deleted_spaces": {"version": 1, "retention_days": 30}
  },
  "limits": {"max_upload_bytes": 5368709120, "max_direct_upload_bytes": 52428800}
}
```

- `version` is the server release (the same as `/health`). `api_version` is
  the `/api/v1` in the paths, which only changes with a breaking API change.
- `stable_ids`: permanent entry IDs and the [ID-based file routes](#id-based-file-routes).
- `conditional_writes`: `etag`, `If-Match` / `If-None-Match` and conflict
  copies ([Conditional writes](#conditional-writes)).
- `change_feed`: [`GET /api/v1/changes`](#change-feed), with its page and
  wait limits and how long changes are kept.
- `device_tokens`: [per-device tokens](#devices) and `401 token_revoked`.
- `recovery_keys`: [recovery keys](#recovery-keys) for password-protected
  accounts and spaces.
- `chunked_uploads`: [chunked upload](#chunked-upload) with this server's
  chunk size, parallel chunks and how long an unfinished upload is kept.
- `deleted_spaces`: deleted spaces can be restored from the trash for
  `retention_days` (`0`: until someone deletes them for good).
- `limits`: `max_upload_bytes` is the largest file (through chunked upload),
  `max_direct_upload_bytes` the largest single-request upload.

`e2ee`: end-to-end encrypted accounts, in beta (see
[End-to-end encrypted accounts](#end-to-end-encrypted-accounts-beta)). Only
listed while the server runs with `IRONDRIVE_E2EE_DEV=1`:

```json
"e2ee": {"version": 1, "beta": true, "formats": ["IDE1"], "kems": [25722], "sig_algs": [1],
         "files": {"version": 1, "chunk_size_bytes": 8388608, "max_bytes": 5370085392, "staged_hours": 24}}
```

`kems` are HPKE KEM IDs (25722 = `0x647a`, X-Wing) and `sig_algs` the
signature algorithms (1 = Ed25519) the server accepts. `files`: the
[E2EE library](#end-to-end-encrypted-files-beta) with its upload chunk
size, the largest blob an upload may declare, and how long an unfinished
upload is kept.

## Auth

### `POST /api/v1/auth/register`

Body: `{"username", "email", "password"}`. No authentication.

`200`: `{"user_id", "username", "role", "setup_complete"}`. The first account
becomes `admin`. Errors: `registration_closed`, `validation`, `conflict`,
`rate_limited`.

### `POST /api/v1/auth/login`

Body: `{"username", "password", "device_name"?}`, or `{"username",
"auth_key", "device_name"?}` for accounts that sign in with a key derived on
the client (see [`POST /api/v1/auth/prelogin`](#post-apiv1authprelogin)).
No authentication.

`200`: `{"token", "setup_complete", "user": {"id", "username", "email", "role"}}`.
With `device_name`, `token` is a device token and the response also has
`device` (as in [Devices](#devices)).
Errors: `unauthorized` (wrong username, password or auth key),
`e2ee_client_required` (a password for an account that signs in with an auth
key), `invalid_request` (both `password` and `auth_key`, or neither),
`rate_limited`, `validation` (bad device name).

With `"pending": true` (and `device_name`), an E2EE account gets a *pending*
device token that only pairs with another device ([E2EE
devices](#e2ee-devices)); `validation` for accounts without E2EE.

### `POST /api/v1/auth/logout`

Ends the session of the bearer token, or revokes the device when called with
a device token. `200`: `{"message"}`.

### `POST /api/v1/auth/setup-library`

Creates the personal library. Optional body (omit or `{}` for the server
tier):

```json
{ "tier": "server | failsafe_user | pure_user",
  "password_mode": "single | separate",
  "password": "login password (password tiers)",
  "encryption_password": "separate encryption password (password_mode=separate)" }
```

`200`: `{"library_id", "encryption_mode", "message"}`. Errors: `conflict`
(already set up), `validation`, `bad_passphrase`.

### `GET /api/v1/auth/encryption`

`200`: `{"tier", "password_mode", "unlocked", "recoverable"}`.

### `PUT /api/v1/auth/encryption`

Changes the account tier. Body:
`{"current_password", "tier", "password_mode", "encryption_password"?}`.
`200`: the new encryption status (as `GET`). Errors: `bad_passphrase`, `validation`, `locked`.

### `POST /api/v1/auth/unlock`

Body: `{"password"}`. Unlocks a password-tier account until it is locked
again or the server restarts. `200`: the encryption status. Errors: `bad_passphrase`, `rate_limited`.

### `POST /api/v1/auth/lock`

Forgets the account's unlocked key. `200`: the encryption status.

### `POST /api/v1/auth/password`

Body: `{"current_password", "new_password", "sign_out_others"?}`. Changes
the login password. Other sessions and device tokens stay signed in, unless
`sign_out_others` is `true`: then every session and device token except the
one making the request is signed out in the same step (revoked device tokens
get `401 token_revoked`). `200`: `{"message", "signed_out": {"sessions",
"devices"}}` with how many were signed out. Errors: `bad_passphrase`,
`validation`.

### `POST /api/v1/auth/encryption-password`

Body: `{"current_password", "new_password"}`. Changes the separate encryption
password (`password_mode=separate`). `200`: `{"message"}`. Errors:
`bad_passphrase`, `validation`.

### `POST /api/v1/auth/reset`

No authentication. Redeems a reset code issued by an admin.
Body: `{"username", "code", "new_password", "new_encryption_password"?}`.
`200`: `{"message"}`. Errors: `bad_passphrase` (wrong or expired code),
`validation`, `rate_limited`.

### `POST /api/v1/admin/users/<id>/reset`

Admin only. Body: `{"reason"?}`. Issues a one-time reset code for user `<id>`.
`200`: the issued code. Errors: `forbidden`, `not_found`,
`recovery_not_available`.

### Recovery keys

Optional, for accounts on a password tier (`failsafe_user`, `pure_user`) and
password-protected spaces. A recovery key is 28 random bytes plus a 2-byte
checksum, written as 12 groups of 4 Crockford base32 characters
(`XXXX-XXXX-...`); case, dashes and spaces are ignored. It is returned once and
never stored. The server keeps an extra wrap of the account's private key (or
the space's data key) under it; the password wraps are unchanged. A malformed
key or a failed checksum is `validation`; a well-formed wrong key is
`bad_passphrase`.

`RecoveryKeyStatus`: `{"enabled", "created_at"?, "last_used_at"?}`.

### `GET /api/v1/auth/recovery-key`

`200`: `RecoveryKeyStatus` plus `"available"` (false on the `server` tier).

### `POST /api/v1/auth/recovery-key`

Creates the account's recovery key, replacing any older one (which stops
working). The account must be unlocked. Body: `{"password"}` (login password).
`200`: `{"recovery_key"}`. Errors: `bad_passphrase`, `locked`, `validation`
(`server` tier), `rate_limited`.

### `POST /api/v1/auth/recovery-key/check`

Body: `{"recovery_key"}`. `200`: `{"message"}` if it's this account's key;
otherwise `bad_passphrase` or `validation`.

### `POST /api/v1/auth/recovery-key/revoke`

Body: `{"password"}`. `200`: `{"message"}`; `404` if there is none.

### `POST /api/v1/auth/recover`

No authentication. Forgotten password: sets a new login password and rewraps
the account's keys under the password that unlocks them (the login password,
or `new_encryption_password` for two-password accounts) in one transaction.
Signs the account out everywhere and adds a security notice
(`target_type: "recovery_key"`). The recovery key keeps working.
Body: `{"username", "recovery_key", "new_password", "new_encryption_password"?}`.
`200`: `{"message"}`. Errors: `bad_passphrase` (unknown user, no recovery key,
or wrong key), `validation`, `conflict` (keys changed meanwhile),
`rate_limited`.

### `GET /api/v1/users/me/security-notices`

Notices about password resets on your account. `200`: an array of notices.

### `POST /api/v1/users/me/security-notices/<id>/ack`

Marks a notice as read. `200`: `{"message"}`.

## Devices

Per-device tokens. A device is `{"id", "name", "state", "created_via"
("login" or "settings"), "created_at", "last_used_at", "current"}`;
`current` is `true` for the device whose token made the request. `state` is
`"active"` (`"pending"` is reserved for approving new devices of end-to-end
encrypted accounts, see [E2EE devices](#e2ee-devices)). `last_used_at` is
updated at most every few minutes.

A device used in the last 7 days keeps a password-protected account
unlocked, like a session that hasn't expired.

### `GET /api/v1/devices`

`200`: `{"devices": [...]}`, most recently used first.

### `POST /api/v1/devices`

Body: `{"name", "password"}`: a name of 1 to 100 characters and your login
password (`403 bad_passphrase` if wrong; rate limited). Makes a device token,
e.g. to paste into an app. Only with a session token: a device token can't
create other devices (`403 forbidden`). `200`: `{"device", "token"}`. The
token is shown only in this response.

### `PUT /api/v1/devices/<id>`

Body: `{"name"}`. Renames the device. `200`: the device. `404` if it isn't
yours.

### `DELETE /api/v1/devices/<id>`

Revokes the device: its token stops working at once (`401 token_revoked`).
An E2EE device's keys and slot go with it (`409 last_slot` if it's the only
way left to open the account's files). `200`: `{"message"}`. `404` if it
isn't yours.

Removing a *different* device that holds an E2EE slot needs the body
`{"password"}` (the login password; the auth key for `login: "client"`
accounts) or `{"recovery_proof": {"challenge_id", "signature"}}` (see
[`POST /api/v1/e2ee/reauth`](#post-apiv1e2eereauth)), so a stolen device
that's still signed in can't remove the others. Without it: `403
reauth_required`; a wrong one: `403 bad_passphrase`; rate limited with the
other password checks. A device removing itself needs no body.

### `POST /api/v1/devices/sign-out-others`

Signs out everywhere else: ends every other session and revokes every device
token, keeping only the session token making the request. Only with a session
token (`403 forbidden` with a device token). `200`: `{"sessions", "devices"}`
with how many were signed out. If any of those devices holds an E2EE slot,
the body needs the password or a recovery-key proof, as for
[`DELETE /api/v1/devices/<id>`](#delete-apiv1devicesid).

## End-to-end encrypted accounts (beta)

Keys for end-to-end encryption are made on the client with
`irondrive-crypto`; the server stores public keys, signed slot rows and
ciphertext, and checks them without any key (`docs/design/e2ee.md` §4.1,
§4.2, §11). Every route here answers `404` unless the server runs with
`IRONDRIVE_E2EE_DEV=1` and lists `features.e2ee`.

Binary fields are standard base64 with padding. IDs are hyphenated UUIDs;
`null` stands for the nil ID in signed records. Times inside signed records
are Unix seconds, other times RFC 3339 in UTC.

**Logging in.** With `login: "client"` the account's login password goes
through the client's KDF (KDF v1: Argon2id, 64 MiB, t = 3, over the NFC
password and the account's salt). The first half gives the *auth key*, which
the server checks like a password; the second half the password-slot key,
which never leaves the client. Wherever this API asks for the login
`password` (here and in [Devices](#devices)), these accounts send the auth
key, base64. The plain-password login and `POST /api/v1/auth/password`
answer `e2ee_client_required` for them. An admin password reset or a
recovery with an older (#118) recovery key gives the account a plain login
password again (`login: "server"`), and restores sign-in only. `login:
"server"` keeps the login password server-side and uses a separate password
for the password slot.

**Passwords** must have at least 10 characters and a zxcvbn score of at
least 3 (`irondrive_crypto::strength`). Clients check this; the server can't.

A **bundle** is `{"key_version", "sig_alg", "sig_pub", "kem_id", "kem_pub",
"created_at", "signature", "continuity_signature"?}`, signed by its own
signing key over the bundle record. `enc_private` is the account's two
private seeds wrapped under the ARK (wrap kinds 7 and 8, 152 bytes).

A **slot** is `{"slot_id", "kind", "ark_version", "recipient_id",
"recipient_key_version", "kem_id", "sealed_ark", "created_by_device",
"signature"}`, signed by the account's current signing key over the slot
record. `kind`: 1 device, 2 password, 3 recovery key. The server rebuilds the
record with the account's own ID and current ARK version, so a slot signed
for another account or version is refused. Responses add `created_at`.

A **recovery key** in a request is `{"salt", "public_key",
"signing_public_key", "slot"}`: the row salt (16 bytes), the X-Wing and
Ed25519 public keys derived from the key, and its slot (kind 3,
`recipient_id` = the recovery ID). The key itself never reaches the server.

Every change is one transaction with a compare-and-swap on what the client
expected (`409 conflict` otherwise), and goes in the account's security log.
An account always keeps a slot (`409 last_slot`) and a recovery path, unless
"no recovery" is recorded (`409 recovery_path_required`).

### `POST /api/v1/auth/prelogin`

Body: `{"username"}`. No authentication, rate limited per address. `200`:
`{"kdf_version": 1, "salt"}`. Every username gets this shape: the real salt
for accounts with `login: "client"`, and a stable made-up salt for unknown
names and every other account, so the answer doesn't show which names exist.

### `GET /api/v1/e2ee/account`

`200`: `{"user_id", "login", "kdf": {"kdf_version", "salt"}, "ark_version",
"key_version", "bundles": [...], "enc_private", "slots": [...],
"devices": [{"device_id", "kind", "sig_alg", "sig_pub", "kem_id", "kem_pub",
"cert_name", "cert_created_at", "cert_key_version", "cert_signature",
"created_at"}], "recovery_key": {"recovery_id", "salt", "public_key", "signing_public_key",
"created_at", "last_used_at"} | null, "no_recovery_at", "recovery_needed",
"has_recovery_path", "created_at"}`. `404 e2ee_not_set_up` without E2EE.

### `POST /api/v1/e2ee/account`

Turns on E2EE. Body: `{"password", "login": "client" | "server", "kdf":
{"version": 1, "salt"}, "auth_key"? (client login only), "ark_version": 1,
"bundle" (key version 1), "enc_private", "password_slot"?, "recovery_key"?,
"no_recovery", "device"?}`. `device` is `{"kind", "keys", "certificate",
"slot"}` for the device whose token makes the request (the desktop app's
first run), as in [approve](#post-apiv1devicesidapprove); the desktop app
plus the password slot is a recovery path. `password` is the current login password, checked once more
(rate limited). It needs a recovery key, or `no_recovery: true` after the
user confirmed the warning (`409 recovery_path_required`), and a slot
(`409 last_slot`). `login: "client"` is refused while the account's
server-side keys are wrapped by the login password (`validation`). `200`: the
account as in `GET`. `409 conflict` if it's already on.

### `POST /api/v1/e2ee/slots`

Body: `{"password", "slot"}` turns the password slot back on (under the
current salt), or `{"password", "recovery_key", "replaces"?}` adds a recovery
key, or replaces the one whose slot ID is `replaces`. Adding one clears "no
recovery". `200`: the account. `409 conflict` if `replaces` isn't the current
recovery slot, or if there is one and `replaces` is missing.

### `DELETE /api/v1/e2ee/slots/<id>`

Body: `{"password", "no_recovery"?}`. Removes the password slot ("open my
files only with my devices or recovery key": `409 device_required` until a
device slot exists) or the recovery key (with `no_recovery: true` if it's the
last recovery path). Device slots go with their device. `200`: the account.

### `POST /api/v1/e2ee/no-recovery`

Body: `{"password", "confirmed": true}`. Records "no recovery". `200`: the
account.

### `POST /api/v1/e2ee/password`

Body: `{"password", "kdf_salt", "auth_key"?, "password_slot"?, "expected":
{"kdf_salt", "password_slot_id"}, "sign_out_others"?}`. A new salt, the new
auth key (client login), and the new password slot (required if the account
has one), swapped in only if the salt and password slot are still the ones in
`expected` (`409 conflict` otherwise). With `sign_out_others`, every other
session and device is signed out in the same transaction. `200`:
`{"message", "signed_out": {"sessions", "devices"}}`.

### `GET /api/v1/e2ee/security-log`

`200`: `{"events": [{"id", "kind", "device_id", "created_at"}]}`, newest
first. Kinds: `e2ee_enabled`, `password_changed`, `password_slot_on`,
`password_slot_off`, `recovery_key_added`, `recovery_key_removed`,
`no_recovery`, `recovered_with_recovery_key`, `device_added`,
`device_removed`, `account_secured`; `device_id` is set for the device
ones.

### `GET /api/v1/users/<id>/keys`

Any signed-in user. `200`: `{"user_id", "key_version", "bundles": [...]}`,
the account's public bundles (no `enc_private`). `404` without E2EE.

### E2EE devices

An E2EE device is a [device token](#devices) plus the device's public keys
(Ed25519 and X-Wing), a certificate signed by the account key, and a device
slot (kind 1, `recipient_id` = the device ID). Kind `app` is the desktop
app; `browser` is a remembered browser. The desktop app counts as a recovery
path while the account has another slot besides it; a browser doesn't.

A new device signs in with `"pending": true` (see
[`POST /api/v1/auth/login`](#post-apiv1authlogin)) and pairs: commit, nonce,
reveal, then both screens show six digits from
`SHA-256("irondrive/v1/pairing-code" ‖ keys ‖ R ‖ N)` (or the approving
client scans the QR code), and the approving client approves. A pending
token is only accepted by the pairing routes (`401` elsewhere) and is
removed after a day without approval. A pairing lasts 10 minutes; a new
commit starts a new attempt, at most 10 per device and 20 per account
per 15 minutes.

`keys` is `{"sig_alg", "sig_pub", "kem_id", "kem_pub"}`. Wrong states are
`409 conflict`.

Removing a device ([`DELETE /api/v1/devices/<id>`](#delete-apiv1devicesid),
signing out with its token, signing out everywhere, a recovery or a password
reset) removes its keys and slot in the same transaction. If that would
leave the account with no slot, it's refused with `409 last_slot`; if it
leaves no recovery path, the account gets `recovery_needed`.

### `POST /api/v1/devices/<id>/commit`

The pending device, for itself. Body: `{"commitment", "kind"}`, the
commitment `SHA-256("irondrive/v1/pairing-commit" ‖ keys ‖ R)` and `app` or
`browser`. `200`: `{"pairing_id", "expires_at"}`.

### `POST /api/v1/devices/<id>/nonce`

One of the account's clients (session or device token). Body:
`{"pairing_id", "nonce"}`, 32 random bytes. Once per pairing. Only the same
token can approve the pairing later. `200`: `{"message"}`.

### `POST /api/v1/devices/<id>/reveal`

The pending device. Body: `{"pairing_id", "keys", "r"}`. The server checks
them against the commitment (`422 bad_commitment`). `200`: `{"message"}`.

### `GET /api/v1/devices/<id>/pairing`

The pending device or the account's clients. `200`: `{"pairing_id",
"device_id", "device_name", "kind", "state" ("committed", "nonce",
"revealed"), "commitment", "nonce", "sig_alg", "sig_pub", "kem_id",
"kem_pub", "r", "expires_at"}`; the nonce appears after step 2, the keys and
`r` after step 3. `404` without an open pairing.

### `POST /api/v1/devices/<id>/approve`

Body: `{"pairing_id", "certificate": {"created_at", "signature"}, "slot"}`
from the client that sent the nonce, after the reveal; or `{"keys", "kind",
"certificate", "slot"}` from the device itself, once it opened the ARK with
the password or the recovery key. The certificate is the account key's
signature over the device-certificate record (user ID, device ID, keys, the
device's name, `created_at`); the slot seals the ARK to the device. One
transaction stores both and makes the token a full one, and the account's
security log gets `device_added`. `200`: `{"message"}`.

### `POST /api/v1/e2ee/account/rotate`

"Remove and secure my account" (`docs/design/e2ee.md` §10.4). Body:
`{"password", "expected": {"ark_version", "key_version"}, "bundle",
"enc_private": [{"key_version", "data"}], "slots": [...], "remove_device"?,
"library_keys"?}`:
a bundle for the next key version with `continuity_signature` (the old key
over the key-continuity record), every bundle's seeds wrapped under the new
ARK, and the new ARK's slots: one for each device and recovery key that
stays, and a password slot if wanted. With an [E2EE library](#end-to-end-encrypted-files-beta),
`library_keys` has every epoch of its root key wrapped under the new ARK
(one root key record each); without them the rotation is `422 malformed`,
since nothing could open the library afterwards. In one transaction, with a
compare-and-swap on both versions, the ARK and key versions go up, the old
slots are replaced, and `remove_device` is revoked. A slot missing for a
device or recovery key that stays is `409 conflict`, also when that device
or key arrived (or a key went) while the request was being checked: the
set is checked again inside the transaction. `200`: the account.

### `POST /api/v1/e2ee/reauth`

Signed in (any token). A challenge to sign with the recovery key instead of
sending the password when removing another device that holds a slot. Body:
what it's for, `{"action": "remove_device", "device_id"}` or `{"action":
"sign_out_others"}` (another action, or `device_id` missing or extra:
`422 validation`). `200`:
`{"challenge_id", "challenge", "user_id", "recovery_id", "salt", "action"}`;
the client derives the recovery key's keys from `user_id` and `salt` and
signs the recovery-challenge record over `challenge` (as for
[`recover/open`](#post-apiv1e2eerecoveropen)). It confirms only that
action (removing that device, or signing out everywhere else), lasts 10
minutes and is used once, right or wrong; it's never accepted by the
recovery sign-in, nor the other way round. `404` if the account has no
recovery key. Rate limited with the other password checks.

### Signing in with a recovery key

Signed out. `start` and `open` are rate limited per address together with
[`POST /api/v1/auth/recover`](#post-apiv1authrecover); `finish` has its own
budget per address. Anything wrong, including an unknown challenge, is
`403 bad_passphrase`.

### `POST /api/v1/e2ee/recover/start`

Body: `{"username"}`. `200`: `{"challenge_id", "challenge", "user_id",
"recovery_id", "salt"}`. The client derives the recovery key's keys from
`user_id` and `salt`. Unknown names and accounts without a recovery key get
made-up values in the same shape, and their challenge is stored too, so the
answer takes as long; it never opens. A challenge lasts 10 minutes.

### `POST /api/v1/e2ee/recover/open`

Body: `{"challenge_id", "signature"}`, the recovery key's Ed25519 signature
over the recovery-challenge record (`"irondrive/v1/recovery-challenge" ‖
user_id ‖ recovery_id ‖ challenge`). `200`: `{"user_id", "login",
"kdf_version", "ark_version", "key_version", "bundle", "enc_private",
"slot"}`, where `slot` is the recovery slot.

### `POST /api/v1/e2ee/recover/finish`

Body: `{"challenge_id", "kdf_salt", "auth_key"?, "password_slot"?,
"new_login_password"?}`: the new salt, the new auth key (client login), the
new password slot signed by the account key, and, for `login: "server"`, a
new login password if that's forgotten too. In one transaction the old
password slot goes, the new one and the new verifier are stored, every
session and device is signed out, and a security notice is recorded (as for
[`POST /api/v1/auth/recover`](#post-apiv1authrecover)). The challenge is used
up. If the recovery key that signed it was replaced or removed since `open`,
it's `403 bad_passphrase` and nothing changes. `200`: `{"message",
"signed_out": {"sessions", "devices"}}`.

## End-to-end encrypted files (beta)

An account with [end-to-end encryption](#end-to-end-encrypted-accounts-beta)
can have an end-to-end encrypted personal library next to its usual one
(`docs/design/e2ee.md` §5–§7, §14). Clients encrypt everything; the server
stores records and ciphertext and checks them without keys. Like the rest
of E2EE, every route here answers `404` unless the server runs with
`IRONDRIVE_E2EE_DEV=1`. `features.e2ee.files` gives the transport chunk
size, the largest blob and how long unfinished uploads are kept.

These are ID routes only: the server has no names. The ID of an E2EE
library or entry on [`/api/v1/files/<id>`](#id-based-file-routes) answers
`409 e2ee_space`.

**Chain records** are the 117-byte key chain records of the `IDE1` format
(§5.2), base64: `kind ‖ child_id ‖ child_key_version ‖ parent_id ‖
parent_key_version ‖ wrap`. The library's root key is a kind 2 record with
child = (library ID, epoch) and parent = (user ID, ARK version). Folder and
file keys are kind 2 records under a key version of their parent (the
library ID for the top level). A version key is a kind 1 record under a
version of its file's key.

**Current keys** (§4.4). A write must use key versions on the entry's
current path: each record's parent is the node's current parent, every key
version on the way was made in the library's current epoch, up to the root
at that epoch. A key version made under a former parent (before a move)
doesn't count: add a new one first
([`POST …/keys`](#post-apiv1e2eeentriesidkeys)). Otherwise it's
`409 stale_key`.

**Names** are `{"enc_name", "name_key_version", "name_mac"}` (§6.1, §6.2):
the name encrypted under a current key version of the parent folder, and
its 32-byte MAC under the folder's name key. MACs are unique among the live
entries of a folder (`409 name_taken`, `details.existing_id`). Entries never
have a plaintext name.

`E2eeEntry`: `{"id", "container_type": "e2ee_library", "container_id",
"parent_id", "kind": "file" | "folder", "name": null, "enc_name",
"name_key_version", "name_mac", "keys": [NodeKey], "etag", "version"?,
"conflicts", "created_by", "created_at", "deleted_at"}`. `keys` are the
entry's own key versions, `NodeKey`: `{"key_version", "parent_id",
"parent_key_version", "epoch", "record"}`. A file's `etag` is its current
version ID, a folder's changes whenever anything below it changes.
`conflicts` counts conflict versions not yet set aside.

`E2eeVersion`: `{"id", "entry_id", "size", "sha256", "enc_meta",
"key_record", "file_key_version", "state": "ok" | "conflict", "current",
"previous_version_id", "source_entry_id", "source_version_id",
"author_id", "author_key_version", "device_id", "author_sig",
"created_at", "deleted_at"}`. `size` and `sha256` are of the ciphertext, as
the server counted and hashed it. A copy or restore has
`source_entry_id`/`source_version_id`: the IDs its blob's header carries.
`author_sig` is the author's account key over the version record (§7.6).

**Writes** to an existing entry need `If-Match` with its etag: `428
precondition_required` without one (`*` doesn't count), `412
precondition_failed` on a mismatch. A version upload that doesn't match is
kept as a conflict version instead (see below).

### `GET /api/v1/e2ee/library`

`200`: `{"id", "epoch", "etag", "root_keys": [{"epoch", "ark_version",
"record"}], "stored_bytes", "created_at"}`. `stored_bytes` is the
ciphertext held for it, old versions, conflicts and the trash included.
`404 e2ee_no_library` before there is one.

### `POST /api/v1/e2ee/library`

Body: `{"id", "root_key"}`: a new random ID and epoch 1 of the root key
under the current ARK. An account has one library (`409 conflict`). A root
key under an older ARK is `409 conflict`. `200`: the library.

### `GET /api/v1/e2ee/entries/<id>`

`200`: an `E2eeEntry`, also for one in the trash.

### `GET /api/v1/e2ee/entries/<id>/children`

A folder's live entries; the library ID lists the top level. `200`:
`{"id", "etag", "entries": [E2eeEntry]}`, folders first. A folder in the
trash is `409 in_trash`.

### `POST /api/v1/e2ee/entries/<id>/folders`

Body: `{"id", "enc_name", "name_key_version", "name_mac", "key"}`: a new
folder in `<id>` with key version 1 under the parent's key. `200`: the
`E2eeEntry`. Errors: `name_taken`, `stale_key`, `in_trash`, `validation`
(more than 61 levels deep).

### `PATCH /api/v1/e2ee/entries/<id>`

Rename or move, with `If-Match`. Body: `{"parent_id"?, "enc_name",
"name_key_version", "name_mac", "key"?}`. A rename sends the name encrypted
again; a move also sends `parent_id` and `key`, the entry's next key version
under the new folder. A folder can't go inside itself (`validation`).
`200`: the `E2eeEntry`.

### `POST /api/v1/e2ee/entries/<id>/keys`

Body: `{"keys": [record]}`: new key versions on the way to `<id>`,
top-down, each the next version of its node under that node's current
parent (after a folder above moved). `200`: the `E2eeEntry`.

### `DELETE /api/v1/e2ee/entries/<id>?<permanent>`

Moves the entry to the trash, with `If-Match`; what's below it goes with
it and comes back with it. `permanent=true` deletes it and everything below
it for good: its versions and keys go, and their blobs are released for
garbage collection once nothing else uses them (a copy elsewhere keeps its
blob). For an entry in the trash `If-Match` isn't needed. `200`:
`{"trashed", "removed"}`.

### `POST /api/v1/e2ee/entries/<id>/restore`

Brings an entry back from the trash, optionally under a new name (body
`{"enc_name", "name_key_version", "name_mac"}`) when its old one is taken
(`409 name_taken`). Its folder must not be in the trash (`409 in_trash`).
`200`: the `E2eeEntry`. The change feed reports it and everything below it.

### `GET /api/v1/e2ee/entries/<id>/versions`

`200`: `{"entry_id", "current_version_id", "versions": [E2eeVersion]}`,
oldest first, conflicts and set-aside versions included.

### `POST /api/v1/e2ee/entries/<id>/versions`

Restore an older version, or "Use this one" on a conflict (§7.3), with
`If-Match`: a new version that reuses an existing blob. Body:
`{"version_id", "source_version_id", "key_record", "previous_version_id"?,
"device_id"?, "author_sig", "keys"?}`. `source_version_id` must be an
original version (not itself a copy). `key_record` wraps the source's
version key again under a current key version of this file; the signed
version record names the source. No upload, no extra quota. `200`: the
`E2eeEntry`, now with the copy as current.

### `POST /api/v1/e2ee/entries/<id>/files`

"Keep both": a new file in folder `<id>` whose first version reuses an
existing version's blob. Body: `{"id", "enc_name", "name_key_version",
"name_mac", "key", "version": {…as above}}`. `200`: the new `E2eeEntry`.

### `DELETE /api/v1/e2ee/versions/<id>`

Sets a version that isn't current aside (a conflict the user doesn't want).
It's purged after the trash retention period. The current version is `409
conflict`. `200`: `{"message"}`.

### `GET /api/v1/e2ee/versions/<id>/blob`

The version's ciphertext as `application/octet-stream`, with `Range`
(`206`, `416`), `Accept-Ranges`, `ETag` (the version ID) and `Repr-Digest:
sha-256=:<base64>:` of the whole blob. Clients check the header names the
version they asked for (§5.4) and that every chunk decrypts.

### `GET /api/v1/e2ee/trash`

`200`: `{"entries": [E2eeEntry]}`: the entries moved to the trash (not what
is inside them), newest first.

### `DELETE /api/v1/e2ee/trash`

Empties the trash. `200`: `{"deleted"}`, the number of entries removed.

### E2EE uploads

1. `POST /api/v1/e2ee/uploads` with the entry (an existing file, or a new
   ID for a new file), a new version ID and the ciphertext `size`. Quota is
   reserved for it now (`507 quota_exceeded`).
2. `PUT /api/v1/e2ee/uploads/<id>/chunks/<index>` for each transport chunk:
   byte ranges of the blob, `chunk_size` each, the last one shorter. They
   have nothing to do with the format's crypto chunks.
3. `POST /api/v1/e2ee/uploads/<id>/commit` with `Content-Digest: sha-256=:<base64>:`
   of the whole blob.

The server counts the bytes itself and never takes a size on trust. At the
commit it assembles the chunks into one blob and checks it (§5.5): the
header parses and names this upload's entry and version, its metadata is
the `enc_meta` sent, its length is the declared size and a valid chunk
layout, its SHA-256 is the `Content-Digest`; the key chain equals the
stored key versions and takes the entry's current path; and the author's
signature over the version record verifies. Errors use the crate's codes:
`digest_mismatch`, `length_mismatch`, `invalid_layout`, `truncated`,
`entry_id_mismatch`, `version_id_mismatch`, `metadata_mismatch`,
`key_chain_mismatch`, `bad_signature`, `unsupported_format`, `malformed`
(all `422`), and `stale_key` (`409`).

The blob is written durably before anything refers to it. If the commit is
then refused, for example with `409 name_taken`, the session keeps the blob
for `staged_hours`, and the commit can be sent again (with another name)
without uploading again. A session that's never committed is released
after that time: its chunks are removed and its quota is given back.

### `POST /api/v1/e2ee/uploads`

Body: `{"container_id", "entry_id", "version_id", "size"}` (`container_id`
is the library ID). `200`: `E2eeUpload`: `{"upload_id", "container_id",
"entry_id", "version_id", "size", "chunk_size", "total_chunks", "state",
"received": [{"index", "size", "sha256"}], "expires_at"}`. Errors:
`quota_exceeded`, `payload_too_large`, `conflict` (version or entry ID
taken), `in_trash`.

### `GET /api/v1/e2ee/uploads/<id>`

`200`: the `E2eeUpload`, with the chunks the server has and the SHA-256 it
computed for each, so a resuming client can compare them with what it
encrypts again before sending more (§7.1). `state`: `uploading`,
`assembled` (the blob is stored, the commit was refused), `committed` or
`released`.

### `PUT /api/v1/e2ee/uploads/<id>/chunks/<index>`

The chunk's raw bytes. Its length must be what the declared size gives
(`validation` otherwise). Sending a chunk again is fine if it's identical;
different bytes are `409 chunk_differs`. `200`: `{"index", "size",
"sha256"}`. A finished, cancelled or expired upload is `410 upload_closed`.

### `POST /api/v1/e2ee/uploads/<id>/commit`

Headers: `Content-Digest` (required, `400 digest_required`) and, for a new
version of an existing file, `If-Match` with its etag. Body: `{"version":
{"key_record", "enc_meta", "previous_version_id"?, "device_id"?,
"author_sig"}, "entry"?: {"parent_id", "enc_name", "name_key_version",
"name_mac", "key"}, "keys"?: [record]}`. `entry` creates a new file (its
key version 1 in `key`); `keys` adds key versions on the path in the same
commit. `device_id` is the device that wrote it, `null` for a browser
session. `200`: `{"entry": E2eeEntry, "version": E2eeVersion}`.

When `If-Match` doesn't match, the upload is still stored, as a version
with `state: "conflict"` that isn't current, and the answer is `412
precondition_failed` with `details`: `{"current_etag", "current_id",
"current_version_id", "conflict_version_id"}`. Nothing is overwritten;
pick one with [`POST …/versions`](#post-apiv1e2eeentriesidversions), keep
both with [`POST …/files`](#post-apiv1e2eeentriesidfiles), or set it aside.
Errors: see [E2EE uploads](#e2ee-uploads), plus `upload_incomplete` (`409`,
`details.missing`), `name_taken`, `in_trash`, `precondition_required`.

### `DELETE /api/v1/e2ee/uploads/<id>`

Cancels the upload: it stops counting toward quota, and its chunks (and
staged blob, if any) go. `200`: `{"upload_id", "message"}`.

## Personal library

All routes need a set-up, unlocked account.

`FsEntry`: `{"id", "parent_id", "etag", "content_sha256"?, "name", "path",
"is_dir", "size"?, "disk_size"?, "mime_type"?, "modified"?, "integrity"?}`.

`id` is permanent: it stays the same when the entry is renamed, moved or
overwritten, and a folder's contents keep their IDs when the folder moves. It
stops resolving while the entry is in the trash and comes back when the entry
is restored, together with the IDs of everything inside it. Deleting for good
drops it. `parent_id` is the ID of the containing folder; for
top-level entries it is the ID of the library (or space) itself. IDs are
assigned the first time an entry is listed or looked up.

`etag` is the entry's current revision, an opaque string. It changes when a
file's content changes, when the entry is renamed or moved, and for a folder
when anything inside it changes (at any depth). Renaming a folder above an
entry doesn't change the entry's etag. Changes made directly on disk, outside
IronDrive, change the etag of the entry itself and of its folder; folders
further up only notice changes made through IronDrive.

`content_sha256` is the SHA-256 of the file's (plaintext) content. It is
recorded when the file is uploaded and only reported while the file is
unchanged on disk; files written before this field existed, or changed
outside IronDrive, have none until `GET /api/v1/files/<id>?hash=true` computes
it. Absent for folders.

### `GET /api/v1/library/list?<path>&<integrity>`

Lists a folder. `integrity=true` adds each file's last integrity result.
`200`: `{"path", "entries": [FsEntry]}`.

### `POST /api/v1/library/mkdir`

Body: `{"path"}`. Creates the folder and any missing parents.
`200`: `{"path", "id", "message"}`.

### `POST /api/v1/library/upload?<path>&<verify>`

Raw file bytes as the body (any content type). Overwrites an existing file.
`verify=true` decrypts the stored file once and checks it before answering.
Limited to 50 MiB (or the server's upload limit if lower); use chunked upload
above that.
Takes `If-Match` / `If-None-Match` ([Conditional writes](#conditional-writes)).
`200`: `{"path", "size", "disk_size", "checksum_sha256", "mime_type", "id",
"parent_id", "etag", "message"}`. `checksum_sha256` is the SHA-256 of the
uploaded content (also for chunked uploads). Errors: `payload_too_large`,
`quota_exceeded`, `validation`, `precondition_failed`.

### `GET /api/v1/library/download?<path>`

The decrypted file, streamed, with `Content-Disposition: attachment`.

### `GET /api/v1/library/zip?<path>`

A folder (or the whole library for `path=""`) as a streamed ZIP.

### `DELETE /api/v1/library/delete?<path>&<permanent>`

Moves the file or folder to the trash, or deletes it for good with
`permanent=true`. Takes `If-Match`. `200`: `{"message", "trash_id"?}`.

### `POST /api/v1/library/rename`

Body: `{"old_path", "new_path"}`. Renames or moves. Takes `If-Match` (for
the entry at `old_path`). `200`: `{"old_path", "new_path", "id"?, "etag",
"message"}` (`id` once the entry has one). Errors: `conflict`, `not_found`,
`precondition_failed`.

### `GET /api/v1/library/info?<path>&<integrity>`

`200`: one `FsEntry`.

### ID-based file routes

The same operations as the path-based library and space routes, addressed by
the entry `id` from listings and `info`. An ID stays valid after a rename or
move. IDs work for your library and for every space you are a member of; the
library's or space's own ID (the `parent_id` of top-level entries) addresses
its root folder. An unknown ID, an ID from another user's library or from a
space you're not a member of is `not_found`. In spaces the usual permissions
apply: writes need `write` (`forbidden` otherwise), `permanent=true` needs
`admin`, and a locked password-protected space is `locked`.

### `GET /api/v1/files/<id>?<integrity>&<hash>`

`200`: one `FsEntry`, like `library/info`. `hash=true` computes
`content_sha256` for a file that has none yet (this reads and decrypts the
whole file once) and records it.

### `GET /api/v1/files/<id>/list?<integrity>`

`200`: `{"path", "entries"}` for a folder. `invalid_request` if the ID is a file.

### `GET /api/v1/files/<id>/download`

Streams a file; `Range` is supported. `invalid_request` if the ID is a folder.

### `DELETE /api/v1/files/<id>?<permanent>`

Like `library/delete`, including `If-Match`. `200`: `{"message", "trash_id"?}`.
The root can't be deleted (`validation`).

### `POST /api/v1/files/<id>/rename`

Body: `{"name"?, "parent_id"?}`. `name` is the new name (no slashes);
`parent_id` is the ID of the destination folder. Either one, or both, to
rename, move, or both. The destination must be in the same library or space.
Takes `If-Match`. `200`: `{"old_path", "new_path", "id", "etag", "message"}`.
Errors: `validation`, `conflict`, `not_found`, `precondition_failed`.

### `POST /api/v1/files/<id>/folders`

Body: `{"name"}`. Creates a folder called `name` in folder `<id>`. `200`: the
new folder's `FsEntry`. Errors: `conflict` (something of that name exists),
`validation` (bad name, or `<id>` is a file).

### `POST /api/v1/files/<id>/upload?<name>&<verify>`

Raw file bytes as the body. Writes a file called `name` into folder `<id>`;
an existing file of that name is replaced (the old one is kept in the trash).
`200`: same body as `library/upload`, with the file's `id` and `parent_id`.
Limits, errors and conditions as for `library/upload`; send
`If-None-Match: *` to never replace an existing file.

### `PUT /api/v1/files/<id>/content?<verify>`

Raw file bytes as the body. Replaces the content of file `<id>`; the ID stays
the same and the old content is kept in the trash. Send `If-Match` with the
etag your edit is based on. `200`: same body as `library/upload`.
`invalid_request` if `<id>` is a folder.

### `GET /api/v1/library/usage?<path>`

`200`: `{"disk_bytes", "file_count", "dir_count"}` for the folder.

### Chunked upload

1. `POST /api/v1/library/chunked/init` with
   `{"path", "total_chunks", "total_bytes", "checksum_sha256"?}`. Instead of
   `path`, send `"id"` to replace that file, or `"parent_id"` and `"name"`
   for a file in that folder (IDs from the same library or space).
   `200`: `{"upload_id", "chunk_size_bytes", "total_chunks", "total_bytes",
   "expires_at", "message"}`. Errors: `validation`, `quota_exceeded`.
2. `PUT /api/v1/library/chunked/upload/<upload_id>/<chunk_index>` with the raw
   chunk bytes (each chunk exactly `chunk_size_bytes`, the last one may be
   shorter). `200`: `{"upload_id", "chunk_index", "received_chunks",
   "total_chunks", "message"}`. Errors: `payload_too_large`, `not_found`.
3. `POST /api/v1/library/chunked/complete` with `{"upload_id", "verify"?}`.
   Takes `If-Match` / `If-None-Match` like a direct upload.
   `200`: same body as a direct upload.

### `POST /api/v1/library/chunked/init`

See [Chunked upload](#chunked-upload).

### `PUT /api/v1/library/chunked/upload/<upload_id>/<chunk_index>`

See [Chunked upload](#chunked-upload).

### `POST /api/v1/library/chunked/complete`

See [Chunked upload](#chunked-upload).

### `GET /api/v1/library/chunked/progress?<upload_id>`

Encryption progress while the `complete` request runs:
`{"active": true, "done_bytes", "total_bytes", "elapsed_ms"}`, or
`{"active": false}` before it starts and after it finishes.

### `DELETE /api/v1/library/chunked/cancel?<upload_id>`

Drops the session and its chunks. `200`: `{"upload_id", "message"}`.

### `GET /api/v1/library/chunked/download/init?<path>`

Starts a chunked download. `200`: `{"token", "filename", "mime_type",
"chunk_size_bytes", "total_chunks", "total_bytes", "expires_at"}`.

### `GET /api/v1/library/chunked/download/chunk?<token>&<index>`

One decrypted chunk as `application/octet-stream`. The token is signed and
expires; no bearer header is needed.

### Trash

`TrashItem`: `{"id", "target_type", "target_id", "original_path", "is_dir",
"size_bytes", "file_count", "deleted_by", "deleted_at", ...}`.

### `GET /api/v1/library/trash`

`200`: `[TrashItem]`.

### `POST /api/v1/library/trash/<id>/restore`

`200`: `{"id", "path", "entry_id", "parent_id", "id_kept", "new_ids"}`.
`id` is the trash item's ID and `path` is where it was restored (with
" (restored)" added to the name if the old one is taken). `entry_id` is the
restored entry's ID, normally the one it had before it was trashed, and so are
the IDs inside a restored folder. `id_kept` is `false` when the entry got a
new ID instead: its old one is in use again (only possible after a database
restore or similar), or it was trashed by a version before IDs were kept.
`new_ids` counts the entries, this one and those inside it, whose old ID was
in use and that got a new one. The change feed reports the restored entry and
everything inside it that had an ID.

### `DELETE /api/v1/library/trash/<id>`

Deletes one item for good. `204`.

### `DELETE /api/v1/library/trash`

Empties the trash. `200`: `{"deleted": n}`.

### Integrity

`IntegrityEvent`: `{"id", "target_type", "target_id", "file_path",
"event_type", "details", "detected_by", "acknowledged", "created_at"}`.

### `GET /api/v1/library/integrity/events`

`200`: `{"events": [IntegrityEvent]}`.

### `POST /api/v1/library/integrity/events/<id>/acknowledge`

`200`: `{"acknowledged": true, "message"}`.

### `GET /api/v1/users/me/notifications`

Unacknowledged integrity events for your library and spaces.
`200`: `{"count", "events": [IntegrityEvent]}`.

### `GET /api/v1/admin/integrity/events?<target_type>&<target_id>`

Admin only. Events for any library or space. `200`: `{"events": [...]}`.

### `POST /api/v1/admin/integrity/scan?<target_type>&<target_id>`

Admin only. Verifies every file of a library or space now. With
`target_type=blob_store&target_id=local` it checks the blob store of E2EE
files without keys: every blob's size and SHA-256 against what was
recorded when it was stored, objects the database doesn't know, and
leftovers of interrupted writes. Problems are recorded as integrity events
(`checksum_mismatch`, `file_truncated`, `blob_missing`, `unknown_blob`,
`leftover`); nothing is deleted or repaired.
`200`: `{"files_scanned", "failures_found", ..., "message"}`.

## Change feed

For sync clients: what changed in your library and in every space you can
see, by entry ID, since a cursor. It covers every change made through
IronDrive (API and web UI): uploads, new folders, renames, moves, deletes,
moves to and restores from the trash. Changes made directly on the server's
disk aren't seen.

1. Call `GET /api/v1/changes` without a cursor and keep the `cursor`.
2. Then list what you want to sync (`GET /api/v1/files/<id>/list`, starting
   from the library ID and each space ID).
3. From then on call `GET /api/v1/changes?cursor=<cursor>` and apply the
   items, then keep the new `cursor`. While `has_more` is `true`, ask again
   right away.

Taking the cursor before listing means nothing that changes during the
listing is missed; it shows up in the feed (possibly as something you
already have, which is harmless).

Each changed entry appears **once per page, as it is now**, not once per
change. Items are oldest change first; within a page an item can name a
`parent_id` that only appears later in the same page, so apply a whole page
before giving up on an unknown parent. Item types:

- `entry`: `target_type` (`library` or `space`), `target_id`, `id`, and
  - `deleted: false` with `entry`: the same object as in a listing (`id`,
    `parent_id`, `name`, `path`, `is_dir`, `size`, `modified`, `etag`,
    `content_sha256`...). New, changed, renamed and moved entries all look
    like this; compare `parent_id` and `name` with what you have.
  - `deleted: true`: gone (deleted or moved to the trash). A deleted folder
    takes everything below it; the entries inside aren't listed. Restoring
    from the trash brings the same IDs back: the entry and everything inside
    it show up again as `deleted: false` (see the restore response's
    `id_kept`).
  - `locked: true` (no `entry`): changed in a space whose key you haven't
    opened. Unlock the space and fetch it (`GET /api/v1/files/<id>`).
- `space_added` (`space_id`, `name`): you can now see this space. List it.
- `space_removed` (`space_id`): you can no longer see it (access removed,
  space deleted). Its changes stop appearing.
- E2EE: `entry` items with `target_type: "e2ee_library"` carry an
  [`E2eeEntry`](#end-to-end-encrypted-files-beta) (encrypted name, no path).
  `keys` items (`scope`: `account` or `library`, `target_id`) say that key
  material changed (slots, bundles, devices, the library's root keys):
  fetch it again.

Folder etags change when anything inside them changes, but the feed only
reports the entries that changed themselves, not every folder above them.
Paths of entries inside a moved folder change too; follow `parent_id`
rather than storing paths. A client that relies on a folder's etag (for
`If-Match` on a folder) can refresh it with `GET /api/v1/files/<id>`.

Changes are kept for 30 days. An older cursor, or one from before the server
was restored from a backup, gets `410 cursor_expired`: list everything again
and start from a new cursor.

### `GET /api/v1/changes?<cursor>&<limit>&<wait>`

`limit`: entries per page (default 500, at most 1000). `wait`: seconds (at
most 30) to hold the request when nothing has changed yet; it returns as
soon as something does. Without a cursor `limit` and `wait` are ignored.

```json
{
  "cursor": "c1.1234.9f2c0a7d41be03e6",
  "has_more": false,
  "items": [
    {"type": "entry", "target_type": "library", "target_id": "…", "id": "…",
     "deleted": false, "entry": {"id": "…", "parent_id": "…", "name": "notes.txt",
     "path": "docs/notes.txt", "is_dir": false, "size": 120, "etag": "…", "…": "…"}},
    {"type": "entry", "target_type": "space", "target_id": "…", "id": "…", "deleted": true},
    {"type": "space_added", "space_id": "…", "name": "Team files"}
  ]
}
```

Cursors are opaque; don't parse them. A malformed one is `400
invalid_request`.

## Groups

`Group`: `{"id", "name", "description", "created_by", "created_at",
"member_count", "user_role"}`.

### `POST /api/v1/groups`

Body: `{"name", "description"?}`. You become the group's `owner`. `200`: `Group`.

Group roles are `owner`, `manager` and `member`.

### `GET /api/v1/groups`

Groups you belong to. `200`: `{"groups": [Group]}`.

### `GET /api/v1/groups/<id>`

`200`: `Group`. Errors: `not_found` (also when you're not a member).

### `PUT /api/v1/groups/<id>`

Owner or managers. Body: `{"name", "description"?}`. `200`: `Group`.

### `DELETE /api/v1/groups/<id>`

Owner only. `200`: `{"message"}`.

### `GET /api/v1/groups/<id>/members`

`200`: `{"members": [{"user_id", "username", "email", "role", "joined_at"}]}`.

### `POST /api/v1/groups/<id>/members`

Owner or managers. Body: `{"username", "role"}` (`member` or `manager`).
`200`: the member, as in the list above. Errors: `not_found`, `conflict`.

### `PUT /api/v1/groups/<id>/members/<user_id>`

Owner or managers. Body: `{"role"}`. `200`: the member.

### `DELETE /api/v1/groups/<id>/members/<user_id>`

Owner or managers, or the member themselves to leave the group. The owner
can't be removed. `200`: `{"message"}`.

## Spaces

`Space`: `{"id", "name", "owner_type", "owner_id", "encryption_mode",
"created_at", "grantee_count", "user_permission"}`.

Permissions are `read`, `write` and `admin`. File routes need `read` to read
and `write` to change anything; sharing and settings need `admin`.

### `POST /api/v1/spaces`

Body: `{"name", "owner_type"?: "user" | "group", "group_id"?, "password"?}`.
`group_id` is required for group spaces. A `password` makes the space
password-protected. `200`: `Space`.

### `GET /api/v1/spaces`

Spaces you can access. `200`: `{"spaces": [Space]}`.

### `GET /api/v1/spaces/<_id>`

`200`: `Space`.

### `PUT /api/v1/spaces/<_id>`

Body: `{"name"}`. `200`: `Space`.

### `DELETE /api/v1/spaces/<_id>`

Moves the space to the trash. Its files, keys and members are kept, and it can
be restored (see "Deleted spaces") until `IRONDRIVE_TRASH_RETENTION_DAYS` have
passed; then it is removed for good. Needs `admin`; for a group-owned space, the
group's owner or a manager (`403` otherwise). `200`: `{"message"}`.

### `GET /api/v1/spaces/<_id>/access`

`200`: `{"access": [{"space_id", "grantee_type", "grantee_id", "permission",
"granted_at", "grantee_name"}]}`.

### `POST /api/v1/spaces/<_id>/access/user`

Body: `{"username", "permission"}`. `200`: the access entry.

### `POST /api/v1/spaces/<_id>/access/group`

Body: `{"group_id", "permission"}`. `200`: the access entry.

### `PUT /api/v1/spaces/<_id>/access/<grantee_type>/<grantee_id>`

Body: `{"permission"}`. `200`: the access entry.

### `DELETE /api/v1/spaces/<_id>/access/<grantee_type>/<grantee_id>`

`200`: `{"message"}`.

### `GET /api/v1/spaces/<_id>/lock-state`

`200`: `{"encryption_mode", "state"}`, where `state` is `open`,
`needs_password`, `account_locked` or `waiting_for_key`.

### `POST /api/v1/spaces/<_id>/unlock`

Body: `{"password"}`. `200`: `{"message"}`. Errors: `bad_passphrase`,
`rate_limited`.

### `POST /api/v1/spaces/<_id>/lock`

`200`: `{"message"}`.

### `PUT /api/v1/spaces/<_id>/protection`

Space admins only. Body: `{"mode": "server" | "members" | "password",
"password"?}`. `200`: the new lock state (as `lock-state`).

### `GET /api/v1/spaces/<_id>/recovery-key`

Space admins only. `200`: `RecoveryKeyStatus` (see Recovery keys).

### `POST /api/v1/spaces/<_id>/recovery-key`

Space admins only; the space must be password-protected and unlocked by the
caller. Creates or replaces the space's recovery key. `200`:
`{"recovery_key"}`. Errors: `locked`, `validation`.

### `POST /api/v1/spaces/<_id>/recovery-key/revoke`

Space admins only. `200`: `{"message"}`; `404` if there is none.

### `POST /api/v1/spaces/<_id>/recover`

Space admins only; works while the space is locked. Forgotten space password:
opens the data key with the recovery key and wraps it under a new password in
one transaction (refused with `conflict` if the protection changed meanwhile).
Other members' unlocks are cleared; the caller is left with the space open.
Body: `{"recovery_key", "new_password"}`. `200`: `{"message"}`. Errors:
`bad_passphrase`, `recovery_not_available` (no recovery key), `validation`,
`rate_limited`.

### Space files

These work like the [personal library](#personal-library) routes, with the same
bodies and responses, under `/api/v1/spaces/<_id>/files/`.
Reading needs `read`, changes need `write`. Deleting with `permanent=true`
skips the trash and needs `admin` (`403` otherwise).

### `GET /api/v1/spaces/<_id>/files/list?<path>&<integrity>`
### `POST /api/v1/spaces/<_id>/files/mkdir`
### `POST /api/v1/spaces/<_id>/files/upload?<path>&<verify>`
### `GET /api/v1/spaces/<_id>/files/download?<path>`
### `GET /api/v1/spaces/<_id>/files/zip?<path>`
### `DELETE /api/v1/spaces/<_id>/files/delete?<path>&<permanent>`
### `POST /api/v1/spaces/<_id>/files/rename`
### `GET /api/v1/spaces/<_id>/files/info?<path>&<integrity>`
### `GET /api/v1/spaces/<_id>/files/usage?<path>`
### `POST /api/v1/spaces/<_id>/files/chunked/init`
### `PUT /api/v1/spaces/<_id>/files/chunked/upload/<upload_id>/<chunk_index>`
### `POST /api/v1/spaces/<_id>/files/chunked/complete`
### `GET /api/v1/spaces/<_id>/files/chunked/progress?<upload_id>`
### `DELETE /api/v1/spaces/<_id>/files/chunked/cancel?<upload_id>`
### `GET /api/v1/spaces/<_id>/files/chunked/download/init?<path>`
### `GET /api/v1/spaces/<_id>/files/chunked/download/chunk?<token>&<index>`

### Space trash

Same as the library trash, for members with `write`. Deleting an item for good
needs `admin`, unless the caller put that item in the trash themselves;
emptying the trash needs `admin` (`403` otherwise).

### `GET /api/v1/spaces/<_id>/trash`
### `POST /api/v1/spaces/<_id>/trash/<id>/restore`

### `DELETE /api/v1/spaces/<_id>/trash/<id>`
### `DELETE /api/v1/spaces/<_id>/trash`

### Deleted spaces

A deleted space is hidden from `GET /api/v1/spaces` and every
`/api/v1/spaces/<_id>/...` route (`404`). It is listed for whoever deleted it,
the owning user, and the owning group's owner and managers; for anyone else
these routes return `404`.

`DeletedSpace`: `{"id", "name", "owner_type", "owner_id", "encryption_mode",
"deleted_at", "deleted_by", "deleted_by_name"}`. `deleted_at` is UTC,
`YYYY-MM-DD HH:MM:SS`.

### `GET /api/v1/trash/spaces`

`200`: `[DeletedSpace]`, most recently deleted first.

### `POST /api/v1/trash/spaces/<space_id>/restore`

Restores the space with its files, members and protection. Members of a
password-protected space type the password again. `200`: `{"id", "name"}`.

### `DELETE /api/v1/trash/spaces/<space_id>`

Deletes the space and its files for good. `204`.
