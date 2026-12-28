//! `/app/`: the browser app for end-to-end encrypted accounts (e2ee.md
//! §12.2). Only while E2EE is on (`IRONDRIVE_E2EE_DEV=1` until slice 4);
//! otherwise everything here is `404` and the server-rendered pages are all
//! there is.
//!
//! - `/app` and `/app/` go to the current build, `/app/<build>/`. So does an
//!   older build's path, since only one build is compiled in. Browsers keep
//!   the `#…` part across the redirect, so links into the app still work.
//! - `/app/<build>/<file>` serves a file of that build with the strict
//!   headers of §12.2.6. `index.html` is `no-cache`; everything else is
//!   immutable, because its path names its build. Nothing may frame any of
//!   it except `preview.html`, the document previews open in (§12.2.7),
//!   which the app itself frames: it has its own CSP
//!   (`web_app::PREVIEW_CSP`, `frame-ancestors 'self'`). Files with brotli or gzip
//!   copies go out compressed to browsers that accept it
//!   (`Content-Encoding`, `Vary: Accept-Encoding`).

use std::path::PathBuf;

use rocket::http::uri::Origin;
use rocket::http::{ContentType, Header, Status};
use rocket::request::Request;
use rocket::response::{self, Redirect, Responder, Response};
use rocket::Route;

use crate::services::e2ee::E2eeFlag;
use crate::services::web_app::{self, App, Encoded, INDEX};

/// A file of the app, with the headers every `/app/` response carries.
pub struct AppFile {
    /// `Content-Security-Policy` and `X-Frame-Options`.
    policy: (&'static str, &'static str),
    bytes: &'static [u8],
    encoded: Encoded,
    content_type: &'static str,
    cache: &'static str,
}

impl<'r> Responder<'r, 'static> for AppFile {
    fn respond_to(self, req: &'r Request<'_>) -> response::Result<'static> {
        let content_type =
            ContentType::parse_flexible(self.content_type).unwrap_or(ContentType::Binary);
        let picked = self.encoded.pick(req.headers().get_one("Accept-Encoding"));
        let bytes = picked.map_or(self.bytes, |(_, bytes)| bytes);
        let mut res = Response::build();
        res.header(content_type)
            .sized_body(bytes.len(), std::io::Cursor::new(bytes));
        if let Some((coding, _)) = picked {
            res.header(Header::new("Content-Encoding", coding));
        }
        if self.encoded.any() {
            res.header(Header::new("Vary", "Accept-Encoding"));
        }
        for (name, value) in with_policy(self.policy) {
            res.header(Header::new(name, value));
        }
        res.header(Header::new("Cache-Control", self.cache));
        res.ok()
    }
}

/// A redirect to the current build, with the same headers.
pub struct ToBuild(String);

impl<'r> Responder<'r, 'static> for ToBuild {
    fn respond_to(self, req: &'r Request<'_>) -> response::Result<'static> {
        let mut res = Redirect::to(self.0).respond_to(req)?;
        for (name, value) in app_headers(INDEX) {
            res.set_header(Header::new(name, value));
        }
        res.set_header(Header::new("Cache-Control", "no-cache"));
        Ok(res)
    }
}

/// The headers of §12.2.6 for the app file `name`. The site-wide fairings
/// leave these alone on `/app/` (see `security_headers_fairing` and
/// `cache_control_fairing`).
pub fn app_headers(name: &str) -> [(&'static str, &'static str); 6] {
    with_policy(web_app::frame_policy(name))
}

fn with_policy((csp, frames): (&'static str, &'static str)) -> [(&'static str, &'static str); 6] {
    [
        ("Content-Security-Policy", csp),
        ("X-Frame-Options", frames),
        ("Cross-Origin-Opener-Policy", "same-origin"),
        ("Cross-Origin-Resource-Policy", "same-origin"),
        ("Referrer-Policy", "no-referrer"),
        ("X-Content-Type-Options", "nosniff"),
    ]
}

#[derive(Responder)]
pub enum AppResponse {
    File(AppFile),
    Redirect(ToBuild),
}

/// GET /app/<path..>
#[get("/app/<path..>")]
pub fn app(
    path: PathBuf,
    uri: &Origin<'_>,
    e2ee: E2eeFlag,
    app: App,
) -> Result<AppResponse, Status> {
    if !e2ee.0 {
        return Err(Status::NotFound);
    }
    let build = app.0.build().ok_or(Status::NotFound)?;
    let to_build = || AppResponse::Redirect(ToBuild(format!("/app/{build}/")));

    let mut parts = path.iter().filter_map(|p| p.to_str());
    if parts.next() != Some(build) {
        return Ok(to_build());
    }
    let name = match (parts.next(), parts.next()) {
        // `/app/<build>` without the slash would resolve `./app.js` wrongly.
        (None, _) if !uri.path().as_str().ends_with('/') => return Ok(to_build()),
        (None, _) => INDEX,
        (Some(name), None) => name,
        // The app is one flat folder.
        (Some(_), Some(_)) => return Err(Status::NotFound),
    };
    let bytes = app.0.file(name).ok_or(Status::NotFound)?;
    Ok(AppResponse::File(AppFile {
        policy: web_app::frame_policy(name),
        bytes,
        encoded: app.0.encoded(name),
        content_type: web_app::content_type(name),
        cache: if name == INDEX {
            "no-cache"
        } else {
            "public, max-age=31536000, immutable"
        },
    }))
}

pub fn routes() -> Vec<Route> {
    routes![app]
}
