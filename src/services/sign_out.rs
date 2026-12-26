//! "Sign out everywhere else": end every session of a user and revoke every
//! device token, except the one making the request. Used on its own (Settings
//! › Devices, `POST /api/v1/devices/sign-out-others`) and as an option when
//! changing the password.

use serde::Serialize;

use crate::db::DbPool;
use crate::errors::AppError;

/// How many sessions and device tokens were signed out.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize)]
pub struct SignedOut {
    pub sessions: u64,
    pub devices: u64,
}

impl SignedOut {
    /// "2 other sessions and 1 device were signed out." for flash messages.
    pub fn summary(&self) -> String {
        fn count(n: u64, one: &str, many: &str) -> String {
            format!("{n} {}", if n == 1 { one } else { many })
        }
        if self.sessions == 0 && self.devices == 0 {
            return "No other sessions or devices were signed in.".into();
        }
        format!(
            "Signed out {} and {}.",
            count(
                self.sessions,
                "other browser or session",
                "other browsers or sessions"
            ),
            count(self.devices, "device", "devices"),
        )
    }
}

/// Sign out everywhere except the token with this hash (see
/// [`crate::guards::caller_token::CallerToken`]); `Except(None)` signs out
/// everything.
#[derive(Debug, Clone, Copy)]
pub struct Except<'a>(pub Option<&'a str>);

/// Sign `user_id` out everywhere except the session or device whose token
/// hashes to `keep` (everything if `None`), on an open transaction.
/// Revoked device tokens get `401 token_revoked` from then on.
pub(crate) async fn others_in(
    conn: &mut sqlx::SqliteConnection,
    user_id: &str,
    keep: Option<&str>,
) -> Result<SignedOut, AppError> {
    // E2EE devices lose their slots with their tokens.
    crate::services::e2ee::devices::forget_all_in(conn, user_id, keep).await?;
    let sessions = sqlx::query("DELETE FROM sessions WHERE user_id = ? AND token_hash IS NOT ?")
        .bind(user_id)
        .bind(keep)
        .execute(&mut *conn)
        .await?
        .rows_affected();
    sqlx::query(
        "INSERT OR IGNORE INTO revoked_device_tokens (token_hash, user_id)
         SELECT token_hash, user_id FROM devices WHERE user_id = ? AND token_hash IS NOT ?",
    )
    .bind(user_id)
    .bind(keep)
    .execute(&mut *conn)
    .await?;
    let devices = sqlx::query("DELETE FROM devices WHERE user_id = ? AND token_hash IS NOT ?")
        .bind(user_id)
        .bind(keep)
        .execute(&mut *conn)
        .await?
        .rows_affected();
    Ok(SignedOut { sessions, devices })
}

/// [`others_in`] in its own transaction.
pub async fn others(
    pool: &DbPool,
    user_id: &str,
    keep: Option<&str>,
) -> Result<SignedOut, AppError> {
    let mut tx = pool.begin().await?;
    let done = others_in(&mut tx, user_id, keep).await?;
    tx.commit().await?;
    tracing::info!(
        user_id,
        sessions = done.sessions,
        devices = done.devices,
        "Signed out everywhere else"
    );
    Ok(done)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn summaries() {
        let s = |sessions, devices| SignedOut { sessions, devices }.summary();
        assert_eq!(s(0, 0), "No other sessions or devices were signed in.");
        assert_eq!(
            s(1, 2),
            "Signed out 1 other browser or session and 2 devices."
        );
        assert_eq!(
            s(3, 1),
            "Signed out 3 other browsers or sessions and 1 device."
        );
    }
}
