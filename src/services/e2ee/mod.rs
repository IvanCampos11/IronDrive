//! End-to-end encrypted accounts (docs/design/e2ee.md §4.1, §4.2, §11).
//!
//! The server never holds a key that opens anything. Clients make the
//! account root key (ARK), the account's key pairs and every slot; the
//! server stores what they send after checking it with `irondrive-crypto`'s
//! keyless `verify` feature: public keys parse, signatures verify against the
//! account's own bundle, slot rows have the right shape and name this
//! account and the current ARK version. Every change is one transaction with
//! a compare-and-swap on the state the client expected.
//!
//! Request types that carry a password or an auth key don't derive `Debug`,
//! so they can't end up in a log line by accident.
//!
//! Files (slice 4) live in an E2EE library on the entries/versions/blobs
//! model: `library`, `tree` (the keyless checks), `uploads` and `commit`,
//! `entries` (folders, moves, trash), `versions`, `keyring`, `scan` and
//! `feed`.
//!
//! It's all off unless the server runs with `IRONDRIVE_E2EE_DEV=1`: the
//! routes answer 404 and the capability isn't listed.

pub mod account;
pub mod b64;
pub mod commit;
pub mod devices;
pub mod entries;
pub mod events;
pub mod feed;
pub mod keyring;
pub mod library;
pub mod login;
pub mod pairing;
pub mod password;
pub mod reauth;
pub mod records;
pub mod recovery;
pub mod rotate;
pub mod scan;
pub mod slots;
pub mod tree;
pub mod uploads;
pub mod versions;
pub mod views;

use irondrive_crypto::Id;
use rocket::http::Status;
use rocket::request::{FromRequest, Outcome, Request};

use crate::errors::AppError;

/// `e2ee_accounts.login`: the login password goes through the client's KDF.
pub const LOGIN_CLIENT: &str = "client";
/// `e2ee_accounts.login`: two-password mode, the login stays server-side.
pub const LOGIN_SERVER: &str = "server";
/// `recovery_keys.owner_type` of a recovery key v2 (§11.1).
pub const OWNER_E2EE: &str = "e2ee_account";
/// `recovery_keys.version` of a recovery key v2.
pub const RECOVERY_V2: i64 = 2;

/// Whether end-to-end encryption is switched on for this server.
#[derive(Debug, Clone, Copy, Default)]
pub struct E2eeSettings {
    pub enabled: bool,
}

impl E2eeSettings {
    /// On with `IRONDRIVE_E2EE_DEV=1`, otherwise off (until slice 4 adds
    /// `[e2ee] enabled`).
    pub fn from_env() -> Self {
        let enabled = std::env::var("IRONDRIVE_E2EE_DEV").is_ok_and(|v| v.trim() == "1");
        if enabled {
            tracing::warn!(
                "End-to-end encryption is on (IRONDRIVE_E2EE_DEV=1). It's unfinished: use it for tests only."
            );
        }
        Self { enabled }
    }

    /// The setting of the server handling `request` (off if none is managed).
    pub fn of(request: &Request<'_>) -> bool {
        request
            .rocket()
            .state::<E2eeSettings>()
            .is_some_and(|s| s.enabled)
    }
}

/// Whether E2EE is on, as a request guard (always succeeds). Reads the
/// managed setting directly, so servers that don't manage one (older test
/// setups) still launch: a `&State` parameter would stop them.
pub struct E2eeFlag(pub bool);

#[rocket::async_trait]
impl<'r> FromRequest<'r> for E2eeFlag {
    type Error = std::convert::Infallible;

    async fn from_request(request: &'r Request<'_>) -> Outcome<Self, Self::Error> {
        Outcome::Success(E2eeFlag(E2eeSettings::of(request)))
    }
}

/// Request guard for the E2EE routes: `404` while E2EE is off. Put it first,
/// so the answer doesn't depend on being signed in.
pub struct E2eeOn;

#[rocket::async_trait]
impl<'r> FromRequest<'r> for E2eeOn {
    type Error = AppError;

    async fn from_request(request: &'r Request<'_>) -> Outcome<Self, Self::Error> {
        if E2eeSettings::of(request) {
            Outcome::Success(E2eeOn)
        } else {
            Outcome::Error((Status::NotFound, AppError::NotFound))
        }
    }
}

pub(crate) fn coded(status: Status, code: &'static str, message: impl Into<String>) -> AppError {
    AppError::Coded {
        status,
        code,
        message: message.into(),
    }
}

/// A value the crate refused: `422` with the crate's error code
/// (`bad_signature`, `invalid_key`, `unsupported_kem`, `malformed`, …).
pub(crate) fn invalid(field: &str, e: irondrive_crypto::Error) -> AppError {
    coded(
        Status::UnprocessableEntity,
        e.code(),
        format!("{field} isn't valid ({}).", e.code()),
    )
}

/// A malformed field the crate didn't look at.
pub(crate) fn malformed(field: &str) -> AppError {
    invalid(field, irondrive_crypto::Error::Malformed)
}

/// The account signs in with a client-derived key (§11.3), so a request that
/// needs the plain password, or the old login form, can't be used.
pub(crate) fn client_required() -> AppError {
    coded(
        Status::Forbidden,
        "e2ee_client_required",
        "This account uses end-to-end encryption. Sign in with the IronDrive app.",
    )
}

/// The request would leave the account with no slot (storage-safety rule 5).
pub(crate) fn last_slot() -> AppError {
    coded(
        Status::Conflict,
        "last_slot",
        "This is the only way left to open your files. Add another one first.",
    )
}

/// The request would leave the account without a recovery path and without
/// the recorded "no recovery" choice (§4.1, §11).
pub(crate) fn recovery_path_required() -> AppError {
    coded(
        Status::Conflict,
        "recovery_path_required",
        "Choose a way to recover your account first, or confirm that you don't want one.",
    )
}

/// The compare-and-swap failed: another change landed first.
pub(crate) fn changed_meanwhile() -> AppError {
    AppError::Conflict("Your encryption keys changed meanwhile. Reload and try again.".into())
}

pub(crate) fn not_set_up() -> AppError {
    coded(
        Status::NotFound,
        "e2ee_not_set_up",
        "End-to-end encryption isn't set up for this account.",
    )
}

/// An ID from a request (hyphenated UUID).
pub(crate) fn parse_id(field: &str, text: &str) -> Result<Id, AppError> {
    Id::parse(text).map_err(|e| invalid(field, e))
}

/// An optional ID from a request: absent or `null` is the nil ID (§4.10).
pub(crate) fn parse_opt_id(field: &str, text: Option<&str>) -> Result<Id, AppError> {
    match text {
        None => Ok(Id::NIL),
        Some(t) => parse_id(field, t),
    }
}

/// The ID of a row the server made (users, devices).
pub(crate) fn stored_id(text: &str) -> Result<Id, AppError> {
    Id::parse(text).map_err(|_| AppError::Internal(format!("Stored ID isn't a UUID: {text}")))
}

/// Unix seconds now.
pub(crate) fn now_secs() -> u64 {
    u64::try_from(chrono::Utc::now().timestamp()).unwrap_or(0)
}

/// Records carry the client's clock; anything more than a day off is refused.
pub(crate) fn check_created_at(field: &str, created_at: u64) -> Result<(), AppError> {
    if now_secs().abs_diff(created_at) > 24 * 3600 {
        return Err(coded(
            Status::UnprocessableEntity,
            "clock_skew",
            format!("{field} is more than a day away from the server's clock."),
        ));
    }
    Ok(())
}

pub(crate) const NOW: &str = "strftime('%Y-%m-%dT%H:%M:%SZ', 'now')";
