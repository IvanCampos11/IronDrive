//! `If-Match` / `If-None-Match` request headers for conditional writes.

use rocket::request::{FromRequest, Outcome, Request};

use crate::services::conditions::{Precondition, Tags};

/// The write conditions a request was sent with. Never fails: without the
/// headers the write is unconditional.
pub struct WriteConditions(pub Precondition);

fn header(request: &Request<'_>, name: &str) -> Option<Tags> {
    let joined = request.headers().get(name).collect::<Vec<_>>().join(",");
    Tags::parse(&joined)
}

#[rocket::async_trait]
impl<'r> FromRequest<'r> for WriteConditions {
    type Error = std::convert::Infallible;

    async fn from_request(request: &'r Request<'_>) -> Outcome<Self, Self::Error> {
        Outcome::Success(WriteConditions(Precondition {
            if_match: header(request, "If-Match"),
            if_none_match: header(request, "If-None-Match"),
        }))
    }
}
