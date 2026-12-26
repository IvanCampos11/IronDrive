//! Any device token of an active account, including one that is still
//! waiting for approval (e2ee.md §11.2). A pending token is good for the
//! pairing routes and nothing else; every other route uses
//! `AuthenticatedUser`, which refuses it.

use rocket::http::Status;
use rocket::request::{FromRequest, Outcome, Request};

use crate::db::DbPool;
use crate::errors::AppError;
use crate::guards::auth_guard::{extract_bearer_token, hash_token, is_valid_token_format};
use crate::services::devices::{self, STATE_PENDING};

pub struct DeviceToken {
    pub device_id: String,
    pub user_id: String,
    pub pending: bool,
}

#[rocket::async_trait]
impl<'r> FromRequest<'r> for DeviceToken {
    type Error = AppError;

    async fn from_request(request: &'r Request<'_>) -> Outcome<Self, Self::Error> {
        let unauthorized = Outcome::Error((Status::Unauthorized, AppError::Unauthorized));
        let Some(token) = extract_bearer_token(request) else {
            return unauthorized;
        };
        if !devices::is_device_token(&token) || !is_valid_token_format(&token) {
            return unauthorized;
        }
        let Some(pool) = request.rocket().state::<DbPool>() else {
            return Outcome::Error((
                Status::InternalServerError,
                AppError::Internal("Database pool not available".into()),
            ));
        };
        let row: Result<Option<(String, String, String)>, sqlx::Error> = sqlx::query_as(
            "SELECT d.id, d.user_id, d.state FROM devices d JOIN users u ON u.id = d.user_id
             WHERE d.token_hash = ? AND u.is_active = 1",
        )
        .bind(hash_token(&token))
        .fetch_optional(pool)
        .await;
        match row {
            Ok(Some((device_id, user_id, state))) => Outcome::Success(DeviceToken {
                device_id,
                user_id,
                pending: state == STATE_PENDING,
            }),
            Ok(None) => unauthorized,
            Err(e) => {
                tracing::error!(error = %e, "Failed to check device token");
                Outcome::Error((
                    Status::InternalServerError,
                    AppError::Internal("Device token check failed".into()),
                ))
            }
        }
    }
}
