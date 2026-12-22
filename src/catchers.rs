//! Catchers for errors Rocket raises itself (no route, body too large, bad
//! JSON, ...). API clients get the same JSON body as [`AppError`]; browsers
//! get the error page, or the sign-in page for a 401.
//!
//! [`AppError`]: crate::errors::AppError

use rocket::http::Status;
use rocket::request::Request;
use rocket::response::{self, Responder, Response};
use rocket::Catcher;
use rocket_dyn_templates::{context, Template};

use crate::errors::{code_for_status, AppError, ErrorBody};
use crate::guards::auth_guard::AuthNote;

/// Every catcher, for `Rocket::register("/", ...)`.
pub fn all() -> Vec<Catcher> {
    catchers![
        catch_400,
        catch_401,
        catch_403,
        catch_404,
        catch_409,
        catch_413,
        catch_422,
        catch_423,
        catch_429,
        catch_500,
        catch_507,
        catch_default,
    ]
}

pub struct CatcherJsonBody {
    status: Status,
    json: String,
}

fn catcher_response(status: Status, message: &str) -> CatcherJsonBody {
    let body = ErrorBody::new(code_for_status(status), message.to_string());
    CatcherJsonBody {
        status,
        json: body.to_json(),
    }
}

/// Title and message for the HTML error page.
fn page_text(status: Status) -> (&'static str, &'static str) {
    match status.code {
        403 => (
            "You don't have access",
            "You don't have permission to view this page.",
        ),
        404 => (
            "Page not found",
            "This page doesn't exist, or it may have been moved or deleted.",
        ),
        413 => (
            "That's too large",
            "The upload is larger than this server accepts.",
        ),
        423 => (
            "This is locked",
            "Unlock the library or space first, then try again.",
        ),
        429 => ("Too many attempts", "Please wait a moment and try again."),
        507 => (
            "Storage is full",
            "Delete files or empty the trash to make room.",
        ),
        400 | 409 | 422 => (
            "That didn't work",
            "The request couldn't be processed. Go back and try again.",
        ),
        _ => (
            "Something went wrong",
            "An unexpected error occurred on the server. Please try again in a moment.",
        ),
    }
}

impl<'r> Responder<'r, 'static> for CatcherJsonBody {
    fn respond_to(self, request: &'r Request<'_>) -> response::Result<'static> {
        let wants_html = request.accept().is_some_and(|a| {
            a.iter().any(|q| {
                let mt = q.media_type();
                mt.top() == "text" && mt.sub() == "html"
            })
        });

        if wants_html {
            // Signed-out browsers go to the sign-in page instead of an error page.
            if self.status == Status::Unauthorized {
                return Response::build()
                    .status(Status::SeeOther)
                    .raw_header("Location", "/login")
                    .ok();
            }
            let (title, message) = page_text(self.status);
            let page = Template::render(
                "errors/error",
                context! { code: self.status.code, title: title, message: message },
            );
            if let Ok(template) = page.respond_to(request) {
                return Response::build_from(template).status(self.status).ok();
            }
        }

        Response::build()
            .status(self.status)
            .header(rocket::http::ContentType::JSON)
            .sized_body(self.json.len(), std::io::Cursor::new(self.json))
            .ok()
    }
}

#[catch(400)]
pub fn catch_400() -> CatcherJsonBody {
    catcher_response(Status::BadRequest, "The request was invalid.")
}

#[catch(401)]
pub fn catch_401(req: &Request<'_>) -> CatcherJsonBody {
    // A revoked device token gets its own code, so apps can say why.
    if req.local_cache(AuthNote::default).revoked {
        let e = AppError::TokenRevoked;
        return CatcherJsonBody {
            status: Status::Unauthorized,
            json: ErrorBody::new(e.code(), e.client_message()).to_json(),
        };
    }
    catcher_response(Status::Unauthorized, "Authentication required.")
}

#[catch(403)]
pub fn catch_403() -> CatcherJsonBody {
    catcher_response(
        Status::Forbidden,
        "You do not have permission to perform this action.",
    )
}

#[catch(404)]
pub fn catch_404() -> CatcherJsonBody {
    catcher_response(Status::NotFound, "The requested resource was not found.")
}

#[catch(409)]
pub fn catch_409() -> CatcherJsonBody {
    catcher_response(
        Status::Conflict,
        "The request conflicts with existing data.",
    )
}

#[catch(413)]
pub fn catch_413() -> CatcherJsonBody {
    catcher_response(
        Status::PayloadTooLarge,
        "The request body is larger than this endpoint accepts.",
    )
}

/// Rocket answers 422 when a JSON or form body doesn't parse or misses a
/// field. That's a malformed request, so it's reported as 400; 422 is kept
/// for `validation` errors from the handlers.
#[catch(422)]
pub fn catch_422() -> CatcherJsonBody {
    catcher_response(Status::BadRequest, "The request body could not be parsed.")
}

#[catch(423)]
pub fn catch_423() -> CatcherJsonBody {
    catcher_response(
        Status::Locked,
        "Library or space is locked. Unlock it first.",
    )
}

#[catch(429)]
pub fn catch_429() -> CatcherJsonBody {
    catcher_response(
        Status::TooManyRequests,
        "Too many attempts. Please wait and try again later.",
    )
}

#[catch(500)]
pub fn catch_500() -> CatcherJsonBody {
    catcher_response(
        Status::InternalServerError,
        "An internal server error occurred.",
    )
}

#[catch(507)]
pub fn catch_507() -> CatcherJsonBody {
    catcher_response(Status::InsufficientStorage, "Not enough storage left.")
}

/// Any other status Rocket raises.
#[catch(default)]
pub fn catch_default(status: Status, _req: &Request<'_>) -> CatcherJsonBody {
    let description = if status.code >= 500 {
        "An internal server error occurred."
    } else {
        "The request could not be completed."
    };
    catcher_response(status, description)
}

#[cfg(test)]
mod tests {
    use super::*;
    use rocket::serde::json::serde_json::{self, Value};

    fn body(c: CatcherJsonBody) -> Value {
        serde_json::from_str(&c.json).unwrap()
    }

    #[test]
    fn catcher_body_has_code_and_message() {
        for (status, code) in [
            (Status::BadRequest, "invalid_request"),
            (Status::Unauthorized, "unauthorized"),
            (Status::Forbidden, "forbidden"),
            (Status::NotFound, "not_found"),
            (Status::Conflict, "conflict"),
            (Status::PayloadTooLarge, "payload_too_large"),
            (Status::Locked, "locked"),
            (Status::TooManyRequests, "rate_limited"),
            (Status::InternalServerError, "internal"),
            (Status::InsufficientStorage, "quota_exceeded"),
            (Status::MethodNotAllowed, "client_error"),
            (Status::ServiceUnavailable, "internal"),
        ] {
            let v = body(catcher_response(status, "x"));
            let e = &v["error"];
            assert_eq!(e["code"], code, "{status}");
            assert_eq!(e["message"], "x");
            assert_eq!(e["description"], "x");
            assert!(e.get("details").is_none());
            assert!(e.get("status").is_none());
        }
    }

    #[test]
    fn rocket_422_is_reported_as_400() {
        let c = catch_422();
        assert_eq!(c.status, Status::BadRequest);
        assert_eq!(body(c)["error"]["code"], "invalid_request");
    }
}
