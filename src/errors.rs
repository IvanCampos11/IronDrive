use rocket::http::Status;
use rocket::request::Request;
use rocket::response::{self, Responder, Response};
use rocket::serde::json::serde_json;
use serde::Serialize;

/// Unified error type. Each variant maps to an HTTP status code and is
/// converted to a JSON response. Sensitive details are logged but never
/// exposed to the client.
#[derive(Debug, thiserror::Error)]
#[allow(dead_code)]
pub enum AppError {
    #[error("not found")]
    NotFound,

    #[error("unauthorized")]
    Unauthorized,

    #[error("forbidden")]
    Forbidden,

    #[error("conflict: {0}")]
    Conflict(String),

    /// Not enough storage left for a write. Sizes are on-disk bytes.
    #[error("quota exceeded: need {needed} bytes, {available} available")]
    QuotaExceeded { needed: u64, available: u64 },

    #[error("registration closed")]
    RegistrationClosed,

    #[error("rate limited")]
    RateLimited,

    #[error("library/space is locked — unlock first")]
    Locked,

    #[error("recovery not available for this encryption mode")]
    RecoveryNotAvailable,

    #[error("validation error: {0}")]
    Validation(String),

    #[error("incorrect passphrase")]
    BadPassphrase,

    /// Request body larger than the endpoint accepts.
    #[error("payload too large: {0}")]
    PayloadTooLarge(String),

    #[error("internal error: {0}")]
    Internal(String),

    #[error(transparent)]
    Sqlx(#[from] sqlx::Error),

    #[error(transparent)]
    Io(#[from] std::io::Error),
}

/// `{"error": {...}}` body shared by `AppError` and the catchers.
/// `status` and `reason` duplicate the HTTP status line and are kept for
/// existing clients; `code` is the stable field to match on.
#[derive(Serialize)]
pub(crate) struct ErrorBody {
    pub status: u16,
    pub reason: String,
    pub code: &'static str,
    pub description: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub details: Option<serde_json::Value>,
}

impl ErrorBody {
    pub fn new(status: Status, code: &'static str, description: String) -> Self {
        Self {
            status: status.code,
            reason: status.reason_lossy().to_string(),
            code,
            description,
            details: None,
        }
    }

    pub fn to_json(&self) -> String {
        serde_json::to_string(&ErrorResponse { error: self }).unwrap_or_else(|_| {
            format!(
                r#"{{"error":{{"status":{},"code":"internal","description":"serialization failed"}}}}"#,
                self.status
            )
        })
    }
}

#[derive(Serialize)]
struct ErrorResponse<'a> {
    error: &'a ErrorBody,
}

/// Stable code for a status raised by Rocket itself (no `AppError`), used by
/// the catchers. Codes match the `AppError` variant with the same status.
pub fn code_for_status(status: Status) -> &'static str {
    match status.code {
        400 | 422 => "invalid_request",
        401 => "unauthorized",
        403 => "forbidden",
        404 => "not_found",
        409 => "conflict",
        413 => "payload_too_large",
        423 => "locked",
        429 => "rate_limited",
        507 => "quota_exceeded",
        400..=499 => "client_error",
        _ => "internal",
    }
}

impl AppError {
    pub fn status(&self) -> Status {
        match self {
            AppError::NotFound => Status::NotFound,
            AppError::Unauthorized => Status::Unauthorized,
            AppError::Forbidden => Status::Forbidden,
            AppError::Conflict(_) => Status::Conflict,
            AppError::QuotaExceeded { .. } => Status::InsufficientStorage,
            AppError::RegistrationClosed => Status::Forbidden,
            AppError::RateLimited => Status::TooManyRequests,
            AppError::Locked => Status::Locked,
            AppError::RecoveryNotAvailable => Status::UnprocessableEntity,
            AppError::Validation(_) => Status::BadRequest,
            AppError::BadPassphrase => Status::Unauthorized,
            AppError::PayloadTooLarge(_) => Status::PayloadTooLarge,
            AppError::Internal(_) => Status::InternalServerError,
            AppError::Sqlx(_) => Status::InternalServerError,
            AppError::Io(_) => Status::InternalServerError,
        }
    }

    /// Stable, machine-readable error code (snake_case). Clients match on
    /// this rather than on the status or the message.
    pub fn code(&self) -> &'static str {
        match self {
            AppError::NotFound => "not_found",
            AppError::Unauthorized => "unauthorized",
            AppError::Forbidden => "forbidden",
            AppError::Conflict(_) => "conflict",
            AppError::QuotaExceeded { .. } => "quota_exceeded",
            AppError::RegistrationClosed => "registration_closed",
            AppError::RateLimited => "rate_limited",
            AppError::Locked => "locked",
            AppError::RecoveryNotAvailable => "recovery_not_available",
            AppError::Validation(_) => "validation",
            AppError::BadPassphrase => "bad_passphrase",
            AppError::PayloadTooLarge(_) => "payload_too_large",
            AppError::Internal(_) | AppError::Sqlx(_) | AppError::Io(_) => "internal",
        }
    }

    /// Extra machine-readable data for some errors, e.g. sizes for
    /// `quota_exceeded`.
    pub fn details(&self) -> Option<serde_json::Value> {
        match self {
            AppError::QuotaExceeded { needed, available } => Some(serde_json::json!({
                "needed": needed,
                "available": available,
            })),
            _ => None,
        }
    }

    /// Message that is safe to show end users (no internal details).
    pub fn client_message(&self) -> String {
        match self {
            AppError::NotFound => "The requested resource was not found.".into(),
            AppError::Unauthorized => "Authentication required.".into(),
            AppError::Forbidden => "You do not have permission to perform this action.".into(),
            AppError::Conflict(msg) => msg.clone(),
            AppError::QuotaExceeded { needed, available } => {
                if *available == 0 {
                    "Your storage is full. Delete files or empty the trash to make room.".into()
                } else {
                    format!(
                        "Not enough storage: this needs {} but only {} is left.",
                        crate::routes::pages::format_bytes(*needed),
                        crate::routes::pages::format_bytes(*available)
                    )
                }
            }
            AppError::RegistrationClosed => "Registration is disabled on this server.".into(),
            AppError::RateLimited => "Too many attempts. Please wait and try again later.".into(),
            AppError::Locked => "Library or space is locked. Unlock it first.".into(),
            AppError::RecoveryNotAvailable => {
                "Recovery is not available for this encryption mode.".into()
            }
            AppError::Validation(msg) => msg.clone(),
            AppError::BadPassphrase => "Incorrect password.".into(),
            AppError::PayloadTooLarge(msg) => msg.clone(),

            AppError::Internal(_) | AppError::Sqlx(_) | AppError::Io(_) => {
                "An internal server error occurred.".into()
            }
        }
    }
}

impl<'r> Responder<'r, 'static> for AppError {
    fn respond_to(self, _request: &'r Request<'_>) -> response::Result<'static> {
        match &self {
            AppError::Sqlx(e) => {
                tracing::error!(error = %e, "Database error");
            }
            AppError::Io(e) => {
                tracing::error!(error = %e, "I/O error");
            }
            AppError::Internal(msg) => {
                tracing::error!(error = %msg, "Internal error");
            }
            _ => {
                tracing::debug!(error = %self, "Client error");
            }
        }

        let status = self.status();
        let mut body = ErrorBody::new(status, self.code(), self.client_message());
        body.details = self.details();
        let json = body.to_json();

        Response::build()
            .status(status)
            .header(rocket::http::ContentType::JSON)
            .sized_body(json.len(), std::io::Cursor::new(json))
            .ok()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use rocket::serde::json::serde_json::Value;

    fn all_variants() -> Vec<AppError> {
        vec![
            AppError::NotFound,
            AppError::Unauthorized,
            AppError::Forbidden,
            AppError::Conflict("taken".into()),
            AppError::QuotaExceeded {
                needed: 10,
                available: 4,
            },
            AppError::RegistrationClosed,
            AppError::RateLimited,
            AppError::Locked,
            AppError::RecoveryNotAvailable,
            AppError::Validation("bad name".into()),
            AppError::BadPassphrase,
            AppError::PayloadTooLarge("too big".into()),
            AppError::Internal("secret detail".into()),
            AppError::Sqlx(sqlx::Error::RowNotFound),
            AppError::Io(std::io::Error::other("disk")),
        ]
    }

    fn body_of(e: &AppError) -> Value {
        let mut body = ErrorBody::new(e.status(), e.code(), e.client_message());
        body.details = e.details();
        serde_json::from_str(&body.to_json()).unwrap()
    }

    #[test]
    fn every_variant_has_status_code_and_body() {
        let expected = [
            (404, "not_found"),
            (401, "unauthorized"),
            (403, "forbidden"),
            (409, "conflict"),
            (507, "quota_exceeded"),
            (403, "registration_closed"),
            (429, "rate_limited"),
            (423, "locked"),
            (422, "recovery_not_available"),
            (400, "validation"),
            (401, "bad_passphrase"),
            (413, "payload_too_large"),
            (500, "internal"),
            (500, "internal"),
            (500, "internal"),
        ];
        let variants = all_variants();
        assert_eq!(variants.len(), expected.len());
        for (e, (status, code)) in variants.iter().zip(expected) {
            assert_eq!(e.status().code, status, "{e:?}");
            assert_eq!(e.code(), code, "{e:?}");
            let v = body_of(e);
            let err = &v["error"];
            assert_eq!(err["status"], status, "{e:?}");
            assert_eq!(err["reason"], e.status().reason_lossy(), "{e:?}");
            assert_eq!(err["code"], code, "{e:?}");
            assert_eq!(err["description"], e.client_message(), "{e:?}");
        }
    }

    #[test]
    fn server_errors_hide_details() {
        for e in all_variants().iter().filter(|e| e.code() == "internal") {
            let v = body_of(e);
            assert_eq!(
                v["error"]["description"],
                "An internal server error occurred."
            );
            assert!(v["error"].get("details").is_none());
        }
    }

    #[test]
    fn quota_exceeded_has_sizes_in_details() {
        let v = body_of(&AppError::QuotaExceeded {
            needed: 10,
            available: 4,
        });
        assert_eq!(v["error"]["details"]["needed"], 10);
        assert_eq!(v["error"]["details"]["available"], 4);
    }

    #[test]
    fn codes_are_snake_case() {
        for e in all_variants() {
            assert!(e.code().chars().all(|c| c.is_ascii_lowercase() || c == '_'));
        }
    }
}
