//! `/app/`, the E2EE browser app (e2ee.md §12.2): only with E2EE on, the
//! strict headers of §12.2.6, build paths, and the embedded build matching
//! its manifest.

use base64::Engine;
use rocket::http::Status;
use rocket::local::asynchronous::{Client, LocalResponse};
use rocket::serde::json::serde_json::{self, Value};
use sha2::{Digest, Sha384};

use crate::services::e2ee::E2eeSettings;
use crate::services::web_app::{build_id, WebApp, CSP, PREVIEW_CSP};

const MANIFEST: &[u8] = br#"{"files":{}}"#;
const FILES: &[(&str, &[u8])] = &[
    ("app-manifest.json", MANIFEST),
    ("index.html", b"<!doctype html><title>IronDrive</title>"),
    ("app.js", b"console.log(1)"),
    ("app.js.br", b"brotli bytes"),
    ("app.js.gz", b"gzip bytes"),
    ("preview.html", b"<!doctype html><iframe sandbox></iframe>"),
];

async fn server(e2ee: bool) -> Client {
    let app: &'static WebApp = Box::leak(Box::new(WebApp::from_files(FILES)));
    let rocket = rocket::build()
        .manage(E2eeSettings { enabled: e2ee })
        .manage(app)
        .mount("/", crate::routes::app::routes())
        .mount("/", crate::routes::health::routes())
        .attach(crate::security_headers_fairing())
        .attach(crate::cache_control_fairing());
    Client::tracked(rocket).await.unwrap()
}

fn header<'a>(r: &'a LocalResponse<'_>, name: &str) -> &'a str {
    r.headers().get_one(name).unwrap_or("")
}

#[tokio::test]
async fn the_app_is_only_there_with_e2ee_on() {
    let client = server(false).await;
    let build = build_id(MANIFEST);
    for url in [
        "/app/".to_string(),
        format!("/app/{build}/"),
        format!("/app/{build}/app.js"),
    ] {
        assert_eq!(
            client.get(url.clone()).dispatch().await.status(),
            Status::NotFound,
            "{url}"
        );
    }
}

#[tokio::test]
async fn app_paths_lead_to_the_current_build() {
    let client = server(true).await;
    let build = build_id(MANIFEST);
    let target = format!("/app/{build}/");
    for url in ["/app/", "/app/0123456789abcdef/", "/app/old/app.js"] {
        let r = client.get(url).dispatch().await;
        assert_eq!(r.status(), Status::SeeOther, "{url}");
        assert_eq!(header(&r, "Location"), target, "{url}");
        assert_eq!(header(&r, "Cache-Control"), "no-cache", "{url}");
        assert_eq!(header(&r, "Content-Security-Policy"), CSP, "{url}");
    }
    // Without the slash, relative paths in the page would go wrong.
    let r = client.get(format!("/app/{build}")).dispatch().await;
    assert_eq!(header(&r, "Location"), target);
}

#[tokio::test]
async fn app_files_carry_the_strict_headers() {
    let client = server(true).await;
    let build = build_id(MANIFEST);

    let r = client.get(format!("/app/{build}/")).dispatch().await;
    assert_eq!(r.status(), Status::Ok);
    assert_eq!(header(&r, "Content-Type"), "text/html; charset=utf-8");
    assert_eq!(header(&r, "Content-Security-Policy"), CSP);
    assert_eq!(header(&r, "Cross-Origin-Opener-Policy"), "same-origin");
    assert_eq!(header(&r, "Cross-Origin-Resource-Policy"), "same-origin");
    assert_eq!(header(&r, "Referrer-Policy"), "no-referrer");
    assert_eq!(header(&r, "X-Content-Type-Options"), "nosniff");
    assert_eq!(header(&r, "Cache-Control"), "no-cache");
    assert!(CSP.contains("require-trusted-types-for 'script'"));
    assert!(!CSP.contains("unsafe-inline") && !CSP.contains("'unsafe-eval'"));

    let r = client.get(format!("/app/{build}/app.js")).dispatch().await;
    assert_eq!(r.status(), Status::Ok);
    assert_eq!(header(&r, "Content-Type"), "text/javascript; charset=utf-8");
    assert_eq!(
        header(&r, "Cache-Control"),
        "public, max-age=31536000, immutable"
    );
    assert_eq!(header(&r, "Content-Security-Policy"), CSP);
    assert_eq!(r.into_string().await.unwrap(), "console.log(1)");

    for missing in ["missing.js", "sub/app.js"] {
        let r = client
            .get(format!("/app/{build}/{missing}"))
            .dispatch()
            .await;
        assert_eq!(r.status(), Status::NotFound, "{missing}");
    }
    // `..` never reaches a file outside the build; it just goes elsewhere.
    let r = client
        .get(format!("/app/{build}/../app.js"))
        .dispatch()
        .await;
    assert_ne!(r.status(), Status::Ok);
}

#[tokio::test]
async fn only_the_preview_document_can_be_framed_and_only_by_the_app() {
    let client = server(true).await;
    let build = build_id(MANIFEST);
    assert!(CSP.contains("frame-ancestors 'none';"));
    assert!(
        CSP.contains("frame-src 'self';"),
        "the app frames only its own documents"
    );
    for url in [
        "/app/".to_string(),
        format!("/app/{build}/"),
        format!("/app/{build}/index.html"),
        format!("/app/{build}/app.js"),
    ] {
        let r = client.get(url.clone()).dispatch().await;
        assert_eq!(header(&r, "Content-Security-Policy"), CSP, "{url}");
        assert_eq!(header(&r, "X-Frame-Options"), "DENY", "{url}");
    }

    let r = client
        .get(format!("/app/{build}/preview.html"))
        .dispatch()
        .await;
    assert_eq!(r.status(), Status::Ok);
    assert_eq!(header(&r, "Content-Type"), "text/html; charset=utf-8");
    assert_eq!(header(&r, "Content-Security-Policy"), PREVIEW_CSP);
    assert_eq!(header(&r, "X-Frame-Options"), "SAMEORIGIN");
    assert_eq!(header(&r, "Cross-Origin-Opener-Policy"), "same-origin");
    assert_eq!(header(&r, "Cross-Origin-Resource-Policy"), "same-origin");
    assert_eq!(header(&r, "Referrer-Policy"), "no-referrer");
    assert_eq!(header(&r, "X-Content-Type-Options"), "nosniff");
    // Framed by the app only; it runs nothing and frames only the preview.
    assert!(PREVIEW_CSP.starts_with("default-src 'none';"));
    assert!(PREVIEW_CSP.contains("frame-ancestors 'self';"));
    assert!(PREVIEW_CSP.contains("frame-src blob:;"));
    assert!(!PREVIEW_CSP.contains("script-src") && !PREVIEW_CSP.contains("unsafe"));
    assert!(PREVIEW_CSP.contains("require-trusted-types-for 'script'"));
}

#[tokio::test]
async fn compressed_copies_go_to_browsers_that_take_them() {
    use rocket::http::Header;
    let client = server(true).await;
    let build = build_id(MANIFEST);
    let url = format!("/app/{build}/app.js");
    for (accept, encoding, body) in [
        (Some("gzip, deflate, br, zstd"), Some("br"), "brotli bytes"),
        (Some("gzip"), Some("gzip"), "gzip bytes"),
        (Some("br;q=0, gzip;q=0.5"), Some("gzip"), "gzip bytes"),
        (Some("identity"), None, "console.log(1)"),
        (None, None, "console.log(1)"),
    ] {
        let mut req = client.get(url.clone());
        if let Some(accept) = accept {
            req = req.header(Header::new("Accept-Encoding", accept));
        }
        let r = req.dispatch().await;
        assert_eq!(r.status(), Status::Ok, "{accept:?}");
        assert_eq!(
            r.headers().get_one("Content-Encoding"),
            encoding,
            "{accept:?}"
        );
        assert_eq!(header(&r, "Vary"), "Accept-Encoding", "{accept:?}");
        assert_eq!(header(&r, "Content-Type"), "text/javascript; charset=utf-8");
        assert_eq!(header(&r, "Content-Security-Policy"), CSP);
        assert_eq!(
            header(&r, "Cache-Control"),
            "public, max-age=31536000, immutable"
        );
        assert_eq!(r.into_string().await.unwrap(), body, "{accept:?}");
    }
    // The copies aren't files of their own, and files without copies go
    // out as they are.
    let r = client
        .get(format!("/app/{build}/app.js.br"))
        .dispatch()
        .await;
    assert_eq!(r.status(), Status::NotFound);
    let r = client
        .get(format!("/app/{build}/"))
        .header(Header::new("Accept-Encoding", "br, gzip"))
        .dispatch()
        .await;
    assert!(r.headers().get_one("Content-Encoding").is_none());
    assert!(r.headers().get_one("Vary").is_none());
}

#[tokio::test]
async fn other_pages_keep_the_site_headers() {
    let client = server(true).await;
    let r = client.get("/health").dispatch().await;
    assert_eq!(r.status(), Status::Ok);
    let csp = header(&r, "Content-Security-Policy");
    assert!(
        csp.starts_with("default-src 'self'; script-src 'self';"),
        "{csp}"
    );
    assert_eq!(
        header(&r, "Referrer-Policy"),
        "strict-origin-when-cross-origin"
    );
    assert_eq!(
        header(&r, "Cache-Control"),
        "no-cache, no-store, must-revalidate"
    );
    assert!(r.headers().get_one("Cross-Origin-Opener-Policy").is_none());
}

/// The build compiled into the binary (`web/dist`) has a manifest that
/// names every file with its SHA-384, and the page loads its script and
/// styles with those hashes.
#[test]
fn the_embedded_build_matches_its_manifest() {
    let app = WebApp::embedded();
    let Some(_) = app.build() else {
        panic!("web/dist is missing: the server should embed the app");
    };
    let manifest: Value = serde_json::from_slice(app.file("app-manifest.json").unwrap()).unwrap();
    let files = manifest["files"].as_object().expect("files");
    assert!(files.contains_key("index.html"));
    for (name, sri) in files {
        let bytes = app
            .file(name)
            .unwrap_or_else(|| panic!("{name} is listed but missing"));
        let hash = base64::engine::general_purpose::STANDARD.encode(Sha384::digest(bytes));
        assert_eq!(
            sri.as_str(),
            Some(format!("sha384-{hash}").as_str()),
            "{name}"
        );
    }
    let index = std::str::from_utf8(app.file("index.html").unwrap()).unwrap();
    for name in ["app.js", "app.css"] {
        let sri = files[name].as_str().unwrap();
        assert!(
            index.contains(&format!("integrity=\"{sri}\"")),
            "{name} in index.html"
        );
    }
    assert!(
        !index.contains("<script>") && !index.contains("style="),
        "nothing inline"
    );
    // The big files have brotli and gzip copies (web/build.mjs; CI checks
    // that they decode to the files), and nothing else has stray ones.
    for name in ["app.js", "crypto.wasm", "strength.wasm"] {
        let copies = app.encoded(name);
        let size = app.file(name).unwrap().len();
        for copy in [copies.br, copies.gzip] {
            let copy = copy.unwrap_or_else(|| panic!("{name} has no brotli and gzip copies"));
            assert!(copy.len() < size, "{name}: the copy is smaller");
        }
    }
    for name in app.encoded_names() {
        assert!(files.contains_key(name), "{name}: copies of a listed file");
    }
}
