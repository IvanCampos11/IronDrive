//! A chunk that was cut short (crash, full disk) must not block the upload.

use rocket::http::{ContentType, Header, Status};
use rocket::local::asynchronous::Client;
use rocket::serde::json::serde_json::{self, json, Value};

use super::page_routes::page_test_client;

fn auth(token: &str) -> Header<'static> {
    Header::new("Authorization", format!("Bearer {token}"))
}

async fn token(client: &Client) -> String {
    let password = "erin-login-password-123";
    let r = client
        .post("/api/v1/auth/register")
        .header(ContentType::JSON)
        .body(
            json!({ "username": "erin", "email": "erin@example.com", "password": password })
                .to_string(),
        )
        .dispatch()
        .await;
    assert_eq!(r.status(), Status::Ok);
    let r = client
        .post("/api/v1/auth/login")
        .header(ContentType::JSON)
        .body(json!({ "username": "erin", "password": password }).to_string())
        .dispatch()
        .await;
    let v: Value = serde_json::from_str(&r.into_string().await.unwrap()).unwrap();
    let token = v["token"].as_str().unwrap().to_string();
    let r = client
        .post("/api/v1/auth/setup-library")
        .header(auth(&token))
        .header(ContentType::JSON)
        .body("{}")
        .dispatch()
        .await;
    assert_eq!(r.status(), Status::Ok);
    token
}

#[tokio::test]
async fn a_chunk_cut_short_by_a_crash_can_be_sent_again() {
    let tmp = tempfile::tempdir().unwrap();
    let client = page_test_client(&tmp).await;
    let token = token(&client).await;
    // Chunked uploads start above one chunk (8 MiB in the test config).
    let chunk = 8 * 1024 * 1024;
    let payload: Vec<u8> = (0..chunk + 1000).map(|i| (i % 251) as u8).collect();

    let r = client
        .post("/api/v1/library/chunked/init")
        .header(auth(&token))
        .header(ContentType::JSON)
        .body(
            json!({ "path": "big.bin", "total_chunks": 2, "total_bytes": payload.len() })
                .to_string(),
        )
        .dispatch()
        .await;
    assert_eq!(r.status(), Status::Ok);
    let v: Value = serde_json::from_str(&r.into_string().await.unwrap()).unwrap();
    let upload_id = v["upload_id"].as_str().unwrap().to_string();

    // What a crash mid-write leaves behind now: a temp file, not a chunk.
    let staging = tmp.path().join("data").join(".chunks").join(&upload_id);
    std::fs::create_dir_all(&staging).unwrap();
    std::fs::write(
        staging.join("00000001.0123abcd.part"),
        &payload[chunk..chunk + 300],
    )
    .unwrap();

    for (index, part) in [&payload[..chunk], &payload[chunk..]]
        .into_iter()
        .enumerate()
    {
        let r = client
            .put(format!(
                "/api/v1/library/chunked/upload/{upload_id}/{index}"
            ))
            .header(auth(&token))
            .body(part)
            .dispatch()
            .await;
        assert_eq!(r.status(), Status::Ok);
        let v: Value = serde_json::from_str(&r.into_string().await.unwrap()).unwrap();
        assert_eq!(v["received_chunks"], index + 1, "{v}");
    }

    let r = client
        .post("/api/v1/library/chunked/complete")
        .header(auth(&token))
        .header(ContentType::JSON)
        .body(json!({ "upload_id": upload_id }).to_string())
        .dispatch()
        .await;
    assert_eq!(r.status(), Status::Ok);

    let r = client
        .get("/api/v1/library/download?path=big.bin")
        .header(auth(&token))
        .dispatch()
        .await;
    assert_eq!(r.status(), Status::Ok);
    assert_eq!(r.into_bytes().await.unwrap(), payload);
    assert!(!staging.exists(), "staging removed after completion");
}
