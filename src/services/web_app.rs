//! The browser app for end-to-end encrypted accounts (e2ee.md §12.2), served
//! from files compiled into the binary (`build.rs` embeds `web/dist`).
//!
//! Every build of the app lives under `/app/<build>/`, where `<build>` comes
//! from the hash of its `app-manifest.json`, so a path never changes what it
//! serves and every file but `index.html` can be cached for good. The
//! manifest lists the SHA-384 of every file; `index.html` loads the rest with
//! Subresource Integrity, so it is the root of trust for one build.

use std::collections::HashMap;
use std::sync::OnceLock;

use rocket::request::{FromRequest, Outcome, Request};
use sha2::{Digest, Sha256};

mod embedded {
    include!(concat!(env!("OUT_DIR"), "/web_app.rs"));
}

/// The manifest every build has.
pub const MANIFEST: &str = "app-manifest.json";
/// The page that loads everything else.
pub const INDEX: &str = "index.html";

/// `Content-Security-Policy` of everything under `/app/` (§12.2.6). Workers
/// also come from `blob:` URLs: the page fetches each worker script with
/// its SRI hash and starts it from those exact bytes, since a `Worker` URL
/// can't carry an `integrity` attribute.
pub const CSP: &str = "default-src 'none'; script-src 'self' 'wasm-unsafe-eval'; \
worker-src 'self' blob:; connect-src 'self'; img-src 'self' blob:; media-src 'self' blob:; \
style-src 'self'; font-src 'self'; frame-src blob:; frame-ancestors 'none'; \
base-uri 'none'; form-action 'self'; require-trusted-types-for 'script'; \
trusted-types irondrive";

/// One build of the app.
pub struct WebApp {
    build: Option<String>,
    files: HashMap<&'static str, &'static [u8]>,
}

impl WebApp {
    /// The build compiled into this binary.
    pub fn embedded() -> &'static WebApp {
        static APP: OnceLock<WebApp> = OnceLock::new();
        APP.get_or_init(|| WebApp::from_files(embedded::FILES))
    }

    /// A build from a list of files (tests use their own).
    pub fn from_files(files: &[(&'static str, &'static [u8])]) -> WebApp {
        let files: HashMap<_, _> = files.iter().copied().collect();
        // Without a manifest and a page there's nothing to serve.
        let build = match (files.get(MANIFEST), files.contains_key(INDEX)) {
            (Some(manifest), true) => Some(build_id(manifest)),
            _ => None,
        };
        WebApp { build, files }
    }

    /// The build ID, or `None` if this binary has no app.
    pub fn build(&self) -> Option<&str> {
        self.build.as_deref()
    }

    /// A file of this build.
    pub fn file(&self, name: &str) -> Option<&'static [u8]> {
        self.build.as_ref()?;
        self.files.get(name).copied()
    }
}

/// The first 16 hex digits of the manifest's SHA-256.
pub fn build_id(manifest: &[u8]) -> String {
    hex::encode(&Sha256::digest(manifest)[..8])
}

/// The `Content-Type` for a file name.
pub fn content_type(name: &str) -> &'static str {
    match name.rsplit_once('.').map(|(_, ext)| ext) {
        Some("html") => "text/html; charset=utf-8",
        Some("js") => "text/javascript; charset=utf-8",
        Some("css") => "text/css; charset=utf-8",
        Some("json") => "application/json",
        Some("wasm") => "application/wasm",
        Some("svg") => "image/svg+xml",
        Some("png") => "image/png",
        _ => "application/octet-stream",
    }
}

/// The app this request is served from: the one a test server manages, or
/// the embedded build. A request guard rather than `&State`, so servers
/// that don't manage one still launch.
pub struct App(pub &'static WebApp);

#[rocket::async_trait]
impl<'r> FromRequest<'r> for App {
    type Error = std::convert::Infallible;

    async fn from_request(request: &'r Request<'_>) -> Outcome<Self, Self::Error> {
        let app = request
            .rocket()
            .state::<&'static WebApp>()
            .copied()
            .unwrap_or_else(WebApp::embedded);
        Outcome::Success(App(app))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_build_needs_a_manifest_and_a_page() {
        assert!(WebApp::from_files(&[]).build().is_none());
        assert!(WebApp::from_files(&[(MANIFEST, b"{}")]).build().is_none());
        let app = WebApp::from_files(&[(MANIFEST, b"{}"), (INDEX, b"<html>")]);
        assert_eq!(app.build(), Some(build_id(b"{}").as_str()));
        assert_eq!(app.file(INDEX), Some(&b"<html>"[..]));
        assert_eq!(app.file("missing.js"), None);
    }

    #[test]
    fn the_build_id_follows_the_manifest() {
        assert_eq!(build_id(b"{}").len(), 16);
        assert_ne!(build_id(b"{}"), build_id(b"{ }"));
    }

    #[test]
    fn types_by_extension() {
        assert_eq!(content_type("app.js"), "text/javascript; charset=utf-8");
        assert_eq!(content_type("crypto.wasm"), "application/wasm");
        assert_eq!(content_type("index.html"), "text/html; charset=utf-8");
        assert_eq!(content_type("README"), "application/octet-stream");
    }
}
