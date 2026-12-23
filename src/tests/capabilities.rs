//! `GET /api/v1/capabilities`.

use rocket::http::Status;
use rocket::serde::json::serde_json::{self, Value};

use super::library_fs::test_client;
use crate::config::AppConfig;

#[tokio::test]
async fn lists_version_and_features_without_signing_in() {
    let tmp = tempfile::tempdir().unwrap();
    let client = test_client(&tmp).await;
    let r = client.get("/api/v1/capabilities").dispatch().await;
    assert_eq!(r.status(), Status::Ok);
    let v: Value = serde_json::from_str(&r.into_string().await.unwrap()).unwrap();

    assert_eq!(v["server"], "IronDrive");
    assert_eq!(v["version"], env!("CARGO_PKG_VERSION"));
    assert_eq!(v["api_version"], 1);

    let features = v["features"].as_object().unwrap();
    let mut names: Vec<&str> = features.keys().map(String::as_str).collect();
    names.sort_unstable();
    assert_eq!(
        names,
        [
            "change_feed",
            "chunked_uploads",
            "conditional_writes",
            "deleted_spaces",
            "device_tokens",
            "recovery_keys",
            "stable_ids",
        ]
    );
    assert!(features.values().all(|f| f["version"].as_u64() >= Some(1)));
    // Not until end-to-end encryption ships.
    assert!(!features.contains_key("e2ee"));

    let config = client.rocket().state::<AppConfig>().unwrap();
    let chunked = &v["features"]["chunked_uploads"];
    assert_eq!(chunked["chunk_size_bytes"], config.chunk_size_bytes);
    assert_eq!(chunked["max_parallel_chunks"], config.max_parallel_chunks);
    assert_eq!(chunked["expiry_hours"], config.chunk_upload_expiry_hours);
    assert_eq!(
        v["features"]["deleted_spaces"]["retention_days"],
        config.trash_retention_days
    );
    let feed = &v["features"]["change_feed"];
    assert_eq!(feed["max_limit"], 1000);
    assert_eq!(feed["max_wait_secs"], 30);
    assert_eq!(feed["retention_days"], 30);
    assert_eq!(v["limits"]["max_upload_bytes"], config.max_upload_bytes);
    assert_eq!(
        v["limits"]["max_direct_upload_bytes"],
        config.direct_upload_limit()
    );

    // The example in docs/API.md names every feature.
    let doc = include_str!("../../docs/API.md");
    for name in features.keys() {
        assert!(
            doc.contains(&format!("\"{name}\": {{\"version\"")),
            "{name} missing from the capabilities example in docs/API.md"
        );
    }
}
