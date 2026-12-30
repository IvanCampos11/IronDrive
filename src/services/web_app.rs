//! The browser app for end-to-end encrypted accounts (e2ee.md §12.2), served
//! from files compiled into the binary (`build.rs` embeds `web/dist`).
//!
//! Every build of the app lives under `/app/<build>/`, where `<build>` comes
//! from the hash of its `app-manifest.json`, so a path never changes what it
//! serves and every file but `index.html` can be cached for good. The
//! manifest lists the SHA-384 of every file; `index.html` loads the rest with
//! Subresource Integrity, so it is the root of trust for one build.
//!
//! `web/dist` also holds brotli and gzip copies of the bigger files
//! (`<file>.br`, `<file>.gz`, made by `web/build.mjs`). They're sent with
//! `Content-Encoding` to browsers that accept them, and aren't files of
//! their own: browsers check SRI on the decoded bytes.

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

/// The document a preview opens in (§12.2.7): it holds the sandboxed frame.
pub const PREVIEW: &str = "preview.html";

/// `Content-Security-Policy` of everything under `/app/` (§12.2.6) but the
/// preview document. Workers also come from `blob:` URLs: the page fetches
/// each worker script with its SRI hash and starts it from those exact
/// bytes, since a `Worker` URL can't carry an `integrity` attribute. The
/// only frame the app opens is the preview document, so `frame-src` is
/// `'self'`, and nothing may frame the app (`frame-ancestors 'none'`).
pub const CSP: &str = "default-src 'none'; script-src 'self' 'wasm-unsafe-eval'; \
worker-src 'self' blob:; connect-src 'self'; img-src 'self' blob:; media-src 'self' blob:; \
style-src 'self'; font-src 'self'; frame-src 'self'; frame-ancestors 'none'; \
base-uri 'none'; form-action 'self'; require-trusted-types-for 'script'; \
trusted-types irondrive";

/// `Content-Security-Policy` of the preview document (§12.2.7). It runs no
/// script and only frames the `blob:` URL of what's previewed, in an
/// `<iframe sandbox>`. That `blob:` document inherits this policy, not the
/// app's: the app makes the URL and points the frame at it through this
/// document. Some browsers (WebKit) apply an inherited `frame-ancestors` to
/// it, so this one says `'self'`: the app, same-origin, may frame it. No
/// other `/app/` document can be framed.
pub const PREVIEW_CSP: &str = "default-src 'none'; style-src 'self'; img-src blob:; \
frame-src blob:; frame-ancestors 'self'; base-uri 'none'; form-action 'none'; \
require-trusted-types-for 'script'; trusted-types 'none'";

/// The `Content-Security-Policy` and `X-Frame-Options` of the app file
/// `name`.
pub fn frame_policy(name: &str) -> (&'static str, &'static str) {
    if name == PREVIEW {
        (PREVIEW_CSP, "SAMEORIGIN")
    } else {
        (CSP, "DENY")
    }
}

/// The precompressed copies of one file.
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
pub struct Encoded {
    pub br: Option<&'static [u8]>,
    pub gzip: Option<&'static [u8]>,
}

impl Encoded {
    pub fn any(&self) -> bool {
        self.br.is_some() || self.gzip.is_some()
    }

    /// What to send for an `Accept-Encoding` header: brotli, then gzip,
    /// if the client takes it; otherwise `None` (the file as it is).
    pub fn pick(&self, accept: Option<&str>) -> Option<(&'static str, &'static [u8])> {
        let accept = accept?;
        [("br", self.br), ("gzip", self.gzip)]
            .into_iter()
            .find_map(|(coding, bytes)| match bytes {
                Some(bytes) if accepts(accept, coding) => Some((coding, bytes)),
                _ => None,
            })
    }
}

/// Whether an `Accept-Encoding` value takes `coding`: named (or `*`) with a
/// `q` above 0. A named entry wins over `*`.
pub fn accepts(header: &str, coding: &str) -> bool {
    let mut star = None;
    for item in header.split(',') {
        let mut parts = item.split(';');
        let token = parts.next().unwrap_or("").trim();
        let q = parts
            .find_map(|p| {
                let p = p.trim();
                p.strip_prefix("q=").or_else(|| p.strip_prefix("Q="))
            })
            .map_or(1.0, |q| q.trim().parse::<f32>().unwrap_or(0.0));
        if token.eq_ignore_ascii_case(coding) {
            return q > 0.0;
        }
        if token == "*" {
            star = Some(q > 0.0);
        }
    }
    star.unwrap_or(false)
}

/// One build of the app.
pub struct WebApp {
    build: Option<String>,
    files: HashMap<&'static str, &'static [u8]>,
    encoded: HashMap<&'static str, Encoded>,
}

impl WebApp {
    /// The build compiled into this binary.
    pub fn embedded() -> &'static WebApp {
        static APP: OnceLock<WebApp> = OnceLock::new();
        APP.get_or_init(|| WebApp::from_files(embedded::FILES))
    }

    /// A build from a list of files (tests use their own).
    pub fn from_files(all: &[(&'static str, &'static [u8])]) -> WebApp {
        let mut files = HashMap::new();
        let mut encoded: HashMap<&'static str, Encoded> = HashMap::new();
        for &(name, bytes) in all {
            if let Some(base) = name.strip_suffix(".br") {
                encoded.entry(base).or_default().br = Some(bytes);
            } else if let Some(base) = name.strip_suffix(".gz") {
                encoded.entry(base).or_default().gzip = Some(bytes);
            } else {
                files.insert(name, bytes);
            }
        }
        // A copy without its file is never served.
        encoded.retain(|name, _| files.contains_key(name));
        // Without a manifest and a page there's nothing to serve.
        let build = match (files.get(MANIFEST), files.contains_key(INDEX)) {
            (Some(manifest), true) => Some(build_id(manifest)),
            _ => None,
        };
        WebApp {
            build,
            files,
            encoded,
        }
    }

    /// The build ID, or `None` if this binary has no app.
    pub fn build(&self) -> Option<&str> {
        self.build.as_deref()
    }

    /// A file of this build. The `.br` and `.gz` copies aren't files.
    pub fn file(&self, name: &str) -> Option<&'static [u8]> {
        self.build.as_ref()?;
        self.files.get(name).copied()
    }

    /// The precompressed copies of a file (none for most small files).
    pub fn encoded(&self, name: &str) -> Encoded {
        self.encoded.get(name).copied().unwrap_or_default()
    }

    /// The names of the files that have copies.
    #[cfg(test)]
    pub fn encoded_names(&self) -> impl Iterator<Item = &'static str> + '_ {
        self.encoded.keys().copied()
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
    fn copies_belong_to_their_file() {
        let app = WebApp::from_files(&[
            (MANIFEST, b"{}"),
            (INDEX, b"<html>"),
            ("app.js", b"js"),
            ("app.js.br", b"BR"),
            ("app.js.gz", b"GZ"),
            ("gone.js.br", b"BR"),
        ]);
        assert_eq!(app.file("app.js.br"), None, "a copy isn't a file");
        let js = app.encoded("app.js");
        assert_eq!((js.br, js.gzip), (Some(&b"BR"[..]), Some(&b"GZ"[..])));
        assert!(!app.encoded("gone.js").any(), "no file, no copy");
        assert!(!app.encoded(INDEX).any());
    }

    #[test]
    fn accept_encoding() {
        assert!(accepts("gzip, deflate, br", "br"));
        assert!(accepts("br;q=0.5, gzip", "br"));
        assert!(accepts("BR", "br"));
        assert!(!accepts("br;q=0, gzip", "br"));
        assert!(!accepts("br; q=0.0", "br"));
        assert!(!accepts("gzip", "br"));
        assert!(!accepts("identity", "gzip"));
        assert!(!accepts("", "gzip"));
        assert!(accepts("*", "gzip"));
        assert!(!accepts("*;q=0", "gzip"));
        assert!(!accepts("*, br;q=0", "br"), "named beats *");
        assert!(accepts("br;q=bogus, *", "gzip"));
        assert!(!accepts("br;q=bogus", "br"), "an unreadable q is 0");

        let both = Encoded {
            br: Some(&b"BR"[..]),
            gzip: Some(&b"GZ"[..]),
        };
        assert_eq!(both.pick(Some("gzip, br")), Some(("br", &b"BR"[..])));
        assert_eq!(both.pick(Some("gzip")), Some(("gzip", &b"GZ"[..])));
        assert_eq!(both.pick(Some("br;q=0, gzip")), Some(("gzip", &b"GZ"[..])));
        assert_eq!(both.pick(Some("identity")), None);
        assert_eq!(both.pick(None), None);
        let gz_only = Encoded {
            br: None,
            gzip: Some(&b"GZ"[..]),
        };
        assert_eq!(gz_only.pick(Some("br")), None);
        assert_eq!(Encoded::default().pick(Some("br, gzip")), None);
    }

    #[test]
    fn types_by_extension() {
        assert_eq!(content_type("app.js"), "text/javascript; charset=utf-8");
        assert_eq!(content_type("crypto.wasm"), "application/wasm");
        assert_eq!(content_type("index.html"), "text/html; charset=utf-8");
        assert_eq!(content_type("README"), "application/octet-stream");
    }
}
