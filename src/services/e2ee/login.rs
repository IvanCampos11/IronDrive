//! Client-derived login (e2ee.md §11.3).
//!
//! For an account with `login = 'client'`, the client runs KDF v1 over the
//! password with the account's salt: the first half gives the *auth key*,
//! which is what the server checks (it stores an Argon2id hash of it in
//! `users.password_hash`, like a password), and the second half the
//! password-slot key, which never leaves the client.
//!
//! `POST /api/v1/auth/prelogin` hands out the salt. Every username gets the
//! same answer shape: the real salt for client-login accounts, and for
//! anything else (unknown names, other accounts) a stable made-up salt,
//! `HMAC(server secret, username)`, so the answer doesn't tell which names
//! exist.
//!
//! The auth key, base64-encoded, is the account's password as far as the
//! server is concerned: it's what login checks, and what E2EE clients send
//! wherever the API asks for the login password (adding a device, slot
//! changes). The old login form gets `e2ee_client_required`.

use hmac::{Hmac, KeyInit, Mac};
use serde::Serialize;
use sha2::Sha256;
use sqlx::SqliteConnection;

use super::{b64, client_required, malformed, LOGIN_CLIENT, LOGIN_SERVER};
use crate::config::AppConfig;
use crate::db::DbPool;
use crate::errors::AppError;

/// What signs a user in. Its `Debug` doesn't show the secret.
#[derive(Clone, Copy)]
pub enum Credential<'a> {
    /// A password typed into a form or sent by an older client.
    Password(&'a str),
    /// The client-derived auth key, base64 (from [`auth_key_text`]).
    AuthKey(&'a str),
}

impl std::fmt::Debug for Credential<'_> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(match self {
            Credential::Password(_) => "Password(..)",
            Credential::AuthKey(_) => "AuthKey(..)",
        })
    }
}

impl<'a> Credential<'a> {
    /// What's checked against `users.password_hash`.
    pub fn secret(&self) -> &'a str {
        match self {
            Credential::Password(s) | Credential::AuthKey(s) => s,
        }
    }
}

/// The answer to prelogin.
#[derive(Debug, Clone, Serialize, PartialEq, Eq)]
pub struct Prelogin {
    pub kdf_version: u8,
    #[serde(with = "b64")]
    pub salt: Vec<u8>,
}

/// The salt for a username that doesn't sign in with a client-derived key.
pub fn fake_salt(config: &AppConfig, username: &str) -> Vec<u8> {
    let key = config.derive_subkey("e2ee-prelogin-salt");
    let mut mac = Hmac::<Sha256>::new_from_slice(&key).expect("HMAC takes keys of any length");
    mac.update(username.trim().as_bytes());
    mac.finalize().into_bytes()[..16].to_vec()
}

/// KDF version and salt for `username`, real or made up. The made-up salt
/// is worked out for every name, so both answers take as long.
pub async fn prelogin(
    pool: &DbPool,
    config: &AppConfig,
    username: &str,
) -> Result<Prelogin, AppError> {
    let made_up = fake_salt(config, username);
    let row: Option<(i64, Vec<u8>)> = sqlx::query_as(
        "SELECT a.kdf_version, a.kdf_salt FROM e2ee_accounts a JOIN users u ON u.id = a.user_id
         WHERE u.username = ? AND a.login = 'client' AND u.is_active = 1",
    )
    .bind(username.trim())
    .fetch_optional(pool)
    .await?;
    Ok(match row {
        Some((version, salt)) => Prelogin {
            kdf_version: u8::try_from(version).unwrap_or(0),
            salt,
        },
        None => Prelogin {
            kdf_version: KDF_V1,
            salt: made_up,
        },
    })
}

/// The KDF version clients run (§11.3). The server never runs the KDF; it
/// only names the version and stores the salt.
pub const KDF_V1: u8 = 1;
/// Length of a KDF salt.
pub const KDF_SALT_LEN: usize = 16;

/// The canonical text of an auth key sent as base64: decoded, 32 bytes, and
/// encoded again, so the hash is always over the same string.
pub fn auth_key_text(field: &str, text: &str) -> Result<String, AppError> {
    match b64::decode(text.trim()) {
        Some(bytes) if bytes.len() == 32 => Ok(b64::encode(&bytes)),
        _ => Err(malformed(field)),
    }
}

/// Whether the account signs in with a client-derived key.
pub async fn uses_client_login<'c, E>(db: E, user_id: &str) -> Result<bool, AppError>
where
    E: sqlx::Executor<'c, Database = sqlx::Sqlite>,
{
    let found: Option<i64> =
        sqlx::query_scalar("SELECT 1 FROM e2ee_accounts WHERE user_id = ? AND login = 'client'")
            .bind(user_id)
            .fetch_optional(db)
            .await?;
    Ok(found.is_some())
}

/// For requests that would set the login password from a plain password, or
/// make it wrap server-side keys: refused for client-login accounts, whose
/// login password the server never sees.
pub async fn refuse_client_login(pool: &DbPool, user_id: &str) -> Result<(), AppError> {
    if uses_client_login(pool, user_id).await? {
        return Err(client_required());
    }
    Ok(())
}

/// An admin password reset or a #118 recovery set a plain login password:
/// from now on the account signs in with it (two-password mode). The
/// password slot, if any, stays as it is and still opens with the old
/// password (e2ee.md §11.6: a reset restores sign-in, never file access).
pub async fn to_server_login_in(
    conn: &mut SqliteConnection,
    user_id: &str,
) -> Result<(), AppError> {
    sqlx::query(sqlx::AssertSqlSafe(format!(
        "UPDATE e2ee_accounts SET login = '{LOGIN_SERVER}', updated_at = {now}
         WHERE user_id = ? AND login = '{LOGIN_CLIENT}'",
        now = super::NOW
    )))
    .bind(user_id)
    .execute(&mut *conn)
    .await?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn credentials_dont_show_their_secret() {
        let shown = format!(
            "{:?} {:?}",
            Credential::Password("hunter2-hunter2"),
            Credential::AuthKey("c2VjcmV0LWF1dGgta2V5")
        );
        assert_eq!(shown, "Password(..) AuthKey(..)");
    }

    #[test]
    fn auth_keys_are_canonical() {
        let key = b64::encode(&[7u8; 32]);
        assert_eq!(auth_key_text("auth_key", &format!(" {key} ")).unwrap(), key);
        assert!(auth_key_text("auth_key", &b64::encode(&[7u8; 31])).is_err());
        assert!(auth_key_text("auth_key", "not base64!").is_err());
    }
}
