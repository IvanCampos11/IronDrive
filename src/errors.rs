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

    /// A device token that was revoked (#100): sign in again (401).
    #[error("token revoked")]
    TokenRevoked,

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

    /// A value in the request is not acceptable (422).
    #[error("validation error: {0}")]
    Validation(String),

    /// The request itself is malformed: unparseable body, wrong types (400).
    #[error("bad request: {0}")]
    BadRequest(String),

    #[error("incorrect passphrase")]
    BadPassphrase,

    /// `If-Match` / `If-None-Match` didn't hold: the entry changed (412).
    #[error("precondition failed")]
    PreconditionFailed(Box<PreconditionDetails>),

    /// A change-feed cursor that can't be continued (too old, or from before
    /// a restore): list everything again and take a new cursor (410).
    #[error("cursor expired")]
    CursorExpired,

    /// Request body larger than the endpoint accepts.
    #[error("payload too large: {0}")]
    PayloadTooLarge(String),

    /// A refusal with its own stable code, e.g. the end-to-end encryption
    /// rules (`last_slot`, `e2ee_client_required`, `bad_signature`).
    #[error("{code}: {message}")]
    Coded {
        status: Status,
        code: &'static str,
        message: String,
    },

    /// Like [`AppError::Coded`], with `details` for the client (e.g. the
    /// versions of an E2EE conflict, or the entry that has a name).
    #[error("{code}: {message}")]
    Detailed {
        status: Status,
        code: &'static str,
        message: String,
        details: serde_json::Value,
    },

    #[error("internal error: {0}")]
    Internal(String),

    #[error(transparent)]
    Sqlx(#[from] sqlx::Error),

    #[error(transparent)]
    Io(#[from] std::io::Error),
}

/// `details` of a `precondition_failed` error.
#[derive(Debug, Default, Clone, Serialize)]
pub struct PreconditionDetails {
    /// The entry's etag now; `None` if nothing is there any more.
    pub current_etag: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub current_id: Option<String>,
    /// Where a rejected upload was kept instead of being dropped.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub conflict_copy: Option<ConflictCopy>,
}

/// A rejected upload, saved under another name next to the original.
#[derive(Debug, Clone, Serialize)]
pub struct ConflictCopy {
    pub path: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub id: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub etag: Option<String>,
}

/// `{"error": {"code", "message", "details"}}`, shared by `AppError` and the
/// catchers. `description` repeats `message` for clients written against the
/// old body; it will be removed in a later release.
pub(crate) struct ErrorBody {
    pub code: &'static str,
    pub message: String,
    pub details: Option<serde_json::Value>,
}

#[derive(Serialize)]
struct WireBody<'a> {
    code: &'static str,
    message: &'a str,
    description: &'a str,
    #[serde(skip_serializing_if = "Option::is_none")]
    details: Option<&'a serde_json::Value>,
}

#[derive(Serialize)]
struct WireResponse<'a> {
    error: WireBody<'a>,
}

impl ErrorBody {
    pub fn new(code: &'static str, message: String) -> Self {
        Self {
            code,
            message,
            details: None,
        }
    }

    pub fn to_json(&self) -> String {
        let wire = WireResponse {
            error: WireBody {
                code: self.code,
                message: &self.message,
                description: &self.message,
                details: self.details.as_ref(),
            },
        };
        serde_json::to_string(&wire).unwrap_or_else(|_| {
            r#"{"error":{"code":"internal","message":"serialization failed","description":"serialization failed"}}"#.into()
        })
    }
}

/// One failed item in a bulk response (`200` with an `errors` array):
/// `{"path" | "id", "code", "message"}`.
#[derive(Debug, Serialize)]
pub struct BulkError {
    #[serde(skip_serializing_if = "Option::is_none")]
    pub path: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub id: Option<String>,
    pub code: &'static str,
    pub message: String,
}

impl BulkError {
    /// A failed item addressed by path (file browser bulk actions).
    pub fn for_path(path: &str, e: &AppError) -> Self {
        log_server_error(e);
        Self {
            path: Some(path.to_string()),
            id: None,
            code: e.code(),
            message: e.client_message(),
        }
    }

    /// A failed item addressed by id (trash bulk actions).
    pub fn for_id(id: &str, e: &AppError) -> Self {
        log_server_error(e);
        Self {
            path: None,
            id: Some(id.to_string()),
            code: e.code(),
            message: e.client_message(),
        }
    }
}

fn log_server_error(e: &AppError) {
    if e.code() == "internal" {
        tracing::error!(error = %e, "Bulk item failed");
    }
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
        412 => "precondition_failed",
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
            AppError::TokenRevoked => Status::Unauthorized,
            AppError::Forbidden => Status::Forbidden,
            AppError::Conflict(_) => Status::Conflict,
            AppError::QuotaExceeded { .. } => Status::InsufficientStorage,
            AppError::RegistrationClosed => Status::Forbidden,
            AppError::RateLimited => Status::TooManyRequests,
            AppError::Locked => Status::Locked,
            AppError::RecoveryNotAvailable => Status::UnprocessableEntity,
            AppError::Validation(_) => Status::UnprocessableEntity,
            AppError::BadRequest(_) => Status::BadRequest,
            AppError::BadPassphrase => Status::Forbidden,
            AppError::PreconditionFailed(_) => Status::PreconditionFailed,
            AppError::CursorExpired => Status::Gone,
            AppError::PayloadTooLarge(_) => Status::PayloadTooLarge,
            AppError::Coded { status, .. } | AppError::Detailed { status, .. } => *status,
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
            AppError::TokenRevoked => "token_revoked",
            AppError::Forbidden => "forbidden",
            AppError::Conflict(_) => "conflict",
            AppError::QuotaExceeded { .. } => "quota_exceeded",
            AppError::RegistrationClosed => "registration_closed",
            AppError::RateLimited => "rate_limited",
            AppError::Locked => "locked",
            AppError::RecoveryNotAvailable => "recovery_not_available",
            AppError::Validation(_) => "validation",
            AppError::BadRequest(_) => "invalid_request",
            AppError::BadPassphrase => "bad_passphrase",
            AppError::PreconditionFailed(_) => "precondition_failed",
            AppError::CursorExpired => "cursor_expired",
            AppError::PayloadTooLarge(_) => "payload_too_large",
            AppError::Coded { code, .. } | AppError::Detailed { code, .. } => code,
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
            AppError::PreconditionFailed(d) => serde_json::to_value(d).ok(),
            AppError::Detailed { details, .. } => Some(details.clone()),
            _ => None,
        }
    }

    /// Message that is safe to show end users (no internal details).
    pub fn client_message(&self) -> String {
        match self {
            AppError::NotFound => "The requested resource was not found.".into(),
            AppError::Unauthorized => "Authentication required.".into(),
            AppError::TokenRevoked => {
                "This device was signed out. Sign in again to keep using it.".into()
            }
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
            AppError::Validation(msg) | AppError::BadRequest(msg) => msg.clone(),
            AppError::BadPassphrase => "Incorrect password.".into(),
            AppError::PreconditionFailed(d) => match &d.conflict_copy {
                Some(copy) => format!(
                    "The file changed since you last saw it. Your upload was kept as \"{}\".",
                    copy.path
                ),
                None => "This changed since you last saw it. Reload and try again.".into(),
            },
            AppError::CursorExpired => {
                "This cursor can't be continued. List everything again and start from a new cursor."
                    .into()
            }
            AppError::PayloadTooLarge(msg)
            | AppError::Coded { message: msg, .. }
            | AppError::Detailed { message: msg, .. } => msg.clone(),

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
        let mut body = ErrorBody::new(self.code(), self.client_message());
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
            AppError::BadRequest("not json".into()),
            AppError::BadPassphrase,
            AppError::PreconditionFailed(Box::default()),
            AppError::PayloadTooLarge("too big".into()),
            AppError::Internal("secret detail".into()),
            AppError::Sqlx(sqlx::Error::RowNotFound),
            AppError::Io(std::io::Error::other("disk")),
        ]
    }

    fn body_of(e: &AppError) -> Value {
        let mut body = ErrorBody::new(e.code(), e.client_message());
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
            (422, "validation"),
            (400, "invalid_request"),
            (403, "bad_passphrase"),
            (412, "precondition_failed"),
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
            assert_eq!(err["code"], code, "{e:?}");
            assert_eq!(err["message"], e.client_message(), "{e:?}");
            assert_eq!(err["description"], err["message"], "{e:?}");
            assert!(err.get("status").is_none() && err.get("reason").is_none());
        }
    }

    #[test]
    fn server_errors_hide_details() {
        for e in all_variants().iter().filter(|e| e.code() == "internal") {
            let v = body_of(e);
            assert_eq!(v["error"]["message"], "An internal server error occurred.");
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
