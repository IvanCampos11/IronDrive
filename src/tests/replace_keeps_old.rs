//! Uploading over a file keeps the old content in the trash (until file
//! versions exist), for direct and chunked uploads, in libraries and spaces.

use rocket::http::{ContentType, Header, Status};
use rocket::local::asynchronous::Client;
use rocket::serde::json::serde_json::{self, json, Value};

use super::group_spaces::{call, download, upload, user};
use super::page_routes::page_test_client;
use crate::config::AppConfig;
use crate::db::DbPool;
use crate::errors::AppError;
use crate::services::fs_service::{TargetKind, UploadResult};
use crate::services::replaced_files;

fn auth(token: &str) -> Header<'static> {
    Header::new("Authorization", format!("Bearer {token}"))
}

async fn put(client: &Client, token: &str, path: &str, body: &[u8]) {
    let r = client
        .post(format!("/api/v1/library/upload?path={path}"))
        .header(auth(token))
        .body(body)
        .dispatch()
        .await;
    assert_eq!(r.status(), Status::Ok);
}

/// Query-string encoding for the characters these tests use.
fn enc(path: &str) -> String {
    path.replace('%', "%25")
        .replace(' ', "%20")
        .replace('(', "%28")
        .replace(')', "%29")
}

async fn get(client: &Client, token: &str, path: &str) -> (Status, Vec<u8>) {
    let r = client
        .get(format!("/api/v1/library/download?path={}", enc(path)))
        .header(auth(token))
        .dispatch()
        .await;
    (r.status(), r.into_bytes().await.unwrap_or_default())
}

async fn library_trash(client: &Client, token: &str) -> Vec<Value> {
    let (s, v) = call(client, "GET", "/api/v1/library/trash", token, None).await;
    assert_eq!(s, Status::Ok, "{v}");
    v.as_array().unwrap().clone()
}

fn is_replaced_name(path: &str, stem: &str, ext: &str) -> bool {
    // "<stem> (replaced YYYY-MM-DD HH.MM)<ext>"
    let Some(rest) = path.strip_prefix(&format!("{stem} (replaced ")) else {
        return false;
    };
    let Some(stamp) = rest.strip_suffix(&format!("){ext}")) else {
        return false;
    };
    stamp.len() == 16 && chrono::NaiveDateTime::parse_from_str(stamp, "%Y-%m-%d %H.%M").is_ok()
}

#[tokio::test]
async fn replacing_a_file_puts_the_old_one_in_the_trash() {
    let tmp = tempfile::tempdir().unwrap();
    let client = page_test_client(&tmp).await;
    let alice = user(&client, "alice", "server").await;

    put(&client, &alice, "docs/report.txt", b"first draft").await;
    assert!(library_trash(&client, &alice).await.is_empty());

    put(&client, &alice, "docs/report.txt", b"final version").await;
    assert_eq!(
        get(&client, &alice, "docs/report.txt").await,
        (Status::Ok, b"final version".to_vec())
    );
    let trash = library_trash(&client, &alice).await;
    assert_eq!(trash.len(), 1, "{trash:?}");
    let original = trash[0]["original_path"].as_str().unwrap();
    assert!(
        is_replaced_name(original, "docs/report", ".txt"),
        "{original}"
    );
    assert_eq!(trash[0]["is_dir"], false);

    // Restoring puts the old version next to the new one.
    let id = trash[0]["id"].as_str().unwrap();
    let (s, v) = call(
        &client,
        "POST",
        &format!("/api/v1/library/trash/{id}/restore"),
        &alice,
        None,
    )
    .await;
    assert_eq!(s, Status::Ok, "{v}");
    assert_eq!(v["path"], original);
    assert_eq!(
        get(&client, &alice, original).await,
        (Status::Ok, b"first draft".to_vec())
    );
    assert_eq!(
        get(&client, &alice, "docs/report.txt").await.1,
        b"final version"
    );
}

#[tokio::test]
async fn replacing_in_a_space_records_who_replaced_it() {
    let tmp = tempfile::tempdir().unwrap();
    let client = page_test_client(&tmp).await;
    let alice = user(&client, "alice", "server").await;
    let bob = user(&client, "bob", "server").await;
    let (s, v) = call(
        &client,
        "POST",
        "/api/v1/spaces",
        &alice,
        Some(json!({ "name": "Team" })),
    )
    .await;
    assert_eq!(s, Status::Ok, "{v}");
    let space = v["id"].as_str().unwrap().to_string();
    let (s, v) = call(
        &client,
        "POST",
        &format!("/api/v1/spaces/{space}/access/user"),
        &alice,
        Some(json!({ "username": "bob", "permission": "write" })),
    )
    .await;
    assert_eq!(s, Status::Ok, "{v}");

    assert_eq!(
        upload(&client, &alice, &space, "plan.md", "v1").await,
        Status::Ok
    );
    assert_eq!(
        upload(&client, &bob, &space, "plan.md", "v2").await,
        Status::Ok
    );
    assert_eq!(
        download(&client, &alice, &space, "plan.md").await,
        (Status::Ok, "v2".to_string())
    );

    let (s, v) = call(
        &client,
        "GET",
        &format!("/api/v1/spaces/{space}/trash"),
        &alice,
        None,
    )
    .await;
    assert_eq!(s, Status::Ok, "{v}");
    let items = v.as_array().unwrap();
    assert_eq!(items.len(), 1, "{v}");
    let (bob_id,): (String,) = sqlx::query_as("SELECT id FROM users WHERE username = 'bob'")
        .fetch_one(client.rocket().state::<DbPool>().unwrap())
        .await
        .unwrap();
    assert_eq!(items[0]["deleted_by"], bob_id.as_str());
    let original = items[0]["original_path"].as_str().unwrap();
    assert!(is_replaced_name(original, "plan", ".md"), "{original}");
}

#[tokio::test]
async fn chunked_uploads_keep_the_replaced_file_too() {
    let tmp = tempfile::tempdir().unwrap();
    let client = page_test_client(&tmp).await;
    let alice = user(&client, "alice", "server").await;
    put(&client, &alice, "big.bin", b"old small content").await;

    // Chunked uploads start above one chunk (8 MiB in the test config).
    let chunk = 8 * 1024 * 1024;
    let payload: Vec<u8> = (0..chunk + 1000).map(|i| (i % 251) as u8).collect();
    let r = client
        .post("/api/v1/library/chunked/init")
        .header(auth(&alice))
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
    for (index, part) in [&payload[..chunk], &payload[chunk..]]
        .into_iter()
        .enumerate()
    {
        let r = client
            .put(format!(
                "/api/v1/library/chunked/upload/{upload_id}/{index}"
            ))
            .header(auth(&alice))
            .body(part)
            .dispatch()
            .await;
        assert_eq!(r.status(), Status::Ok);
    }
    let r = client
        .post("/api/v1/library/chunked/complete")
        .header(auth(&alice))
        .header(ContentType::JSON)
        .body(json!({ "upload_id": upload_id }).to_string())
        .dispatch()
        .await;
    assert_eq!(r.status(), Status::Ok);

    assert_eq!(get(&client, &alice, "big.bin").await.1, payload);
    let trash = library_trash(&client, &alice).await;
    assert_eq!(trash.len(), 1, "{trash:?}");
    let original = trash[0]["original_path"].as_str().unwrap();
    assert!(is_replaced_name(original, "big", ".bin"), "{original}");
    let id = trash[0]["id"].as_str().unwrap();
    let (s, _) = call(
        &client,
        "POST",
        &format!("/api/v1/library/trash/{id}/restore"),
        &alice,
        None,
    )
    .await;
    assert_eq!(s, Status::Ok);
    assert_eq!(get(&client, &alice, original).await.1, b"old small content");
}

#[tokio::test]
async fn a_failed_upload_leaves_the_file_and_no_trash_entry() {
    let tmp = tempfile::tempdir().unwrap();
    let client = page_test_client(&tmp).await;
    let alice = user(&client, "alice", "server").await;
    put(&client, &alice, "keep.txt", b"original").await;

    let pool = client.rocket().state::<DbPool>().unwrap();
    let config = client.rocket().state::<AppConfig>().unwrap();
    let (lib,): (String,) = sqlx::query_as("SELECT id FROM personal_libraries LIMIT 1")
        .fetch_one(pool)
        .await
        .unwrap();
    let result: Result<UploadResult, AppError> = replaced_files::replacing(
        pool,
        config,
        TargetKind::Library,
        &lib,
        "keep.txt",
        None,
        async { Err(AppError::Internal("disk full".into())) },
    )
    .await;
    assert!(result.is_err());

    assert!(library_trash(&client, &alice).await.is_empty());
    let trash_dir = std::path::Path::new(&config.data_dir)
        .join("libraries")
        .join(&lib)
        .join(".trash");
    let leftovers = std::fs::read_dir(&trash_dir)
        .map(|d| d.count())
        .unwrap_or(0);
    assert_eq!(leftovers, 0);
    assert_eq!(
        get(&client, &alice, "keep.txt").await,
        (Status::Ok, b"original".to_vec())
    );

    // Uploading a new file (nothing replaced) adds nothing to the trash.
    put(&client, &alice, "new.txt", b"new").await;
    assert!(library_trash(&client, &alice).await.is_empty());
}
