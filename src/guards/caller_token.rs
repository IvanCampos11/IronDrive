//! The token a request was made with, so "sign out everywhere else" can
//! keep it.

use rocket::request::{FromRequest, Outcome, Request};

use crate::guards::auth_guard::{extract_bearer_token, hash_token};
use crate::guards::session_guard::extract_cookie_token;

/// Hash of the bearer token (session or device) or, without one, of the
/// session cookie. `None` if the request has neither. Only says which
/// token to keep; authentication is still up to the other guards.
pub struct CallerToken(pub Option<String>);

#[rocket::async_trait]
impl<'r> FromRequest<'r> for CallerToken {
    type Error = std::convert::Infallible;

    async fn from_request(request: &'r Request<'_>) -> Outcome<Self, Self::Error> {
        let token = extract_bearer_token(request).or_else(|| extract_cookie_token(request));
        Outcome::Success(CallerToken(token.map(|t| hash_token(&t))))
    }
}
