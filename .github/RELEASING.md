# Releasing IronDrive

Releases are automatic. You choose the version bump with a PR label and write
the release notes in the PR description; CI does the rest.

## The flow

```
feature PR ──merge──▶ dev ──▶ v0.8.0-rc.1   pre-release, image :edge
feature PR ──merge──▶ dev ──▶ v0.8.0-rc.2
dev ──────── merge ─▶ main ─▶ v0.8.0        stable release, images :latest :0.8 :0.8.0
```

1. **Open a PR into `dev`** and give it one version label:
   `semver-major`/`major`, `semver-minor`/`minor` or `semver-patch`/`patch`.
   No label means merging won't cut a release (fine for small chores).
2. **Fill in "Release notes"** in the PR description: a sentence or two for
   users, plus bullets if useful. The *PR release notes* check shows a
   preview of how the entry will look in the release.
3. **Merge.** A pre-release tag `vX.Y.Z-rc.N` is created, which builds
   a Docker image (`:edge`) and a GitHub pre-release.
4. **When dev is ready, open a PR from `dev` into `main`** (no label needed) and
   merge it. The pending version is released as stable `vX.Y.Z`. The
   "Release notes" section of *this* PR becomes the release's introduction,
   so it's a good place for a short overview of the whole release.

Hotfix: a PR straight into `main` with `semver-patch` releases `vX.Y.(Z+1)`.
Merge `main` back into `dev` afterwards.

## Labels that shape the notes

| Label | Effect |
| --- | --- |
| `highlight` | Shown in full under **Highlights** at the top. Use for the 1–3 changes worth talking about. |
| `breaking` / major | **Breaking changes** |
| `feature`, `enhancement` / minor | **New** |
| `bug`, `fix` / patch | **Fixes** |
| `security`, `performance`, `documentation` | Their own sections |
| `chore`, `dependencies`, `refactor`, `test`, `ci`, `build` | Folded into **Maintenance** |
| `skip-changelog` | Left out |

Anything in a PR's **Upgrade notes** section is collected under
**Before you upgrade** at the top of the release.

## What each release publishes

- A `ghcr.io/<owner>/irondrive` image for linux/amd64, with SBOM and build
  provenance (`gh attestation verify oci://ghcr.io/<owner>/irondrive:<tag> --repo <owner>/IronDrive`).
- A GitHub release with the generated notes, plus `app-manifest.json` (the
  E2EE web app's files and hashes, its hash in the notes) and, once the key
  is set up, `app-manifest.json.minisig`. No standalone binaries are
  published; run the image, or build from source with `cargo build --release`.

arm64 images were dropped because they were built under emulation and took
about an hour per release. To bring them back, add `linux/arm64` to
`platforms` in `release.yml` (and `docker/setup-qemu-action`), or build them
natively on an `ubuntu-24.04-arm` runner.

The version shown on `/health` and in Settings comes from the tag: release
builds stamp it into `Cargo.toml` before compiling. The version committed
in `Cargo.toml` is only used for local builds.

## Setup (once)

- Secret `RELEASE_TOKEN`: a fine-grained personal access token for this repo
  with **Contents: read and write**. Tags pushed with the default token don't
  trigger the release workflow, so this one is needed.
- Labels above: created. `semver-*` are the version labels the workflows read.
- Branch protection on `dev` and `main`: changes go through a PR, and the CI
  checks *Format*, *Clippy*, *Test* and *Compiled CSS is up to date* must pass.
  No review approval is required, so you can merge your own PRs. Admins can
  bypass in an emergency.
- Branches are deleted automatically after their PR is merged.
- Secret `APP_MANIFEST_SIGNING_KEY` (optional until the E2EE beta): the
  minisign secret key that signs the web app's `app-manifest.json`
  (docs/design/e2ee.md §12.2.8). Without it, releases attach the manifest
  unsigned, with a warning. Setting it up, once:
  1. On a machine you trust: `minisign -G -W -p app-manifest.pub -s
     app-manifest.key` (`-W`: no password, CI can't type one). Keep an
     offline copy of `app-manifest.key`; losing it means a new key that
     users have to learn about.
  2. Store the whole contents of `app-manifest.key` as the repository
     secret `APP_MANIFEST_SIGNING_KEY` (Settings → Secrets and variables →
     Actions).
  3. In a PR, replace `web/app-manifest.pub` (a placeholder until then)
     with the new `app-manifest.pub`, and add its second line (`RW…`) to
     the README next to the web app.
  4. Remove `app-manifest.key` from that machine, apart from the offline
     copy.

  The release job signs, then checks the signature with
  `web/app-manifest.pub` (`node web/verify.mjs`). If the secret is set but
  the committed key is still the placeholder or a different key, the
  release stops before anything is published. Anyone can check a release,
  or a running server against it, with `web/verify.mjs` (see web/README.md).

## Dependency updates

Routine Dependabot version updates are off. Dependabot **security** updates
are on: when a dependency has a known vulnerability, a PR into `dev` arrives
labelled `security` + `semver-patch`, so merging it cuts a patch pre-release.
Promote it to `main` like any other change (or cherry-pick it as a hotfix).

## Trying the notes locally

```sh
python3 .github/scripts/release_notes.py --repo <owner>/IronDrive --tag v0.7.0
python3 .github/scripts/release_notes.py --repo <owner>/IronDrive --pr 42
```
