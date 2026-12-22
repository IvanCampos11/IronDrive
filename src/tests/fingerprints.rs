//! Etags and content hashes in listings and info (#99).

use rocket::http::Status;
use rocket::local::asynchronous::Client;
use rocket::serde::json::serde_json::{json, Value};

use super::id_routes::{call, password, raw};
use super::library_fs::{auth_header, create_ready_user, test_client};
use super::page_routes::page_test_client;
use crate::db::DbPool;
use crate::services::crypto_service::sha256_bytes;

fn sha(data: &[u8]) -> String {
    hex::encode(sha256_bytes(data))
}

async fn info(client: &Client, token: &str, path: &str) -> Value {
    let (status, v) = call(
        client,
        token,
        "GET",
        &format!("/api/v1/library/info?path={path}"),
        None,
    )
    .await;
    assert_eq!(status, Status::Ok, "{path}: {v}");
    v
}

async fn etag(client: &Client, token: &str, path: &str) -> String {
    let v = info(client, token, path).await;
    let e = v["etag"].as_str().expect("entry has an etag").to_string();
    assert_eq!(e.len(), 32);
    e
}

async fn put(client: &Client, token: &str, path: &str, body: &str) -> Value {
    let (status, v) = raw(
        client,
        token,
        "POST",
        &format!("/api/v1/library/upload?path={path}"),
        body,
    )
    .await;
    assert_eq!(status, Status::Ok, "{v}");
    v
}

async fn mkdir(client: &Client, token: &str, path: &str) {
    let (status, _) = call(
        client,
        token,
        "POST",
        "/api/v1/library/mkdir",
        Some(json!({ "path": path })),
    )
    .await;
    assert_eq!(status, Status::Ok);
}

async fn rename(client: &Client, token: &str, old: &str, new: &str) {
    let (status, _) = call(
        client,
        token,
        "POST",
        "/api/v1/library/rename",
        Some(json!({ "old_path": old, "new_path": new })),
    )
    .await;
    assert_eq!(status, Status::Ok);
}

async fn library_id(client: &Client, token: &str) -> String {
    mkdir(client, token, "probe").await;
    let v = info(client, token, "probe").await;
    v["parent_id"].as_str().unwrap().to_string()
}

/// Etag of the library root, addressed by the library ID.
async fn root(client: &Client, token: &str, lib: &str) -> String {
    let (status, v) = call(client, token, "GET", &format!("/api/v1/files/{lib}"), None).await;
    assert_eq!(status, Status::Ok, "{v}");
    v["etag"].as_str().unwrap().to_string()
}

#[tokio::test]
async fn file_etags_change_with_content_and_name_only() {
    let tmp = tempfile::tempdir().unwrap();
    let client = test_client(&tmp).await;
    let alice = create_ready_user(&client, "alice", "alice@example.com", &password()).await;
    mkdir(&client, &alice, "docs").await;
    put(&client, &alice, "docs/a.txt", "one").await;
    put(&client, &alice, "docs/b.txt", "other").await;

    let first = etag(&client, &alice, "docs/a.txt").await;
    assert_eq!(etag(&client, &alice, "docs/a.txt").await, first, "stable");

    // A sibling changing doesn't touch this file's etag.
    put(&client, &alice, "docs/b.txt", "other, changed").await;
    assert_eq!(etag(&client, &alice, "docs/a.txt").await, first);

    // New content: new etag.
    put(&client, &alice, "docs/a.txt", "two").await;
    let second = etag(&client, &alice, "docs/a.txt").await;
    assert_ne!(second, first);

    // Renaming a folder above it keeps it; renaming the file changes it.
    rename(&client, &alice, "docs", "papers").await;
    assert_eq!(etag(&client, &alice, "papers/a.txt").await, second);
    rename(&client, &alice, "papers/a.txt", "papers/c.txt").await;
    assert_ne!(etag(&client, &alice, "papers/c.txt").await, second);

    // Listings carry the same etags as info.
    let (_, list) = call(
        &client,
        &alice,
        "GET",
        "/api/v1/library/list?path=papers",
        None,
    )
    .await;
    let b = list["entries"]
        .as_array()
        .unwrap()
        .iter()
        .find(|e| e["name"] == "b.txt")
        .unwrap()
        .clone();
    assert_eq!(b["etag"], etag(&client, &alice, "papers/b.txt").await);
}

#[tokio::test]
async fn folder_etags_change_when_anything_inside_changes() {
    let tmp = tempfile::tempdir().unwrap();
    let client = test_client(&tmp).await;
    let alice = create_ready_user(&client, "alice", "alice@example.com", &password()).await;
    let lib = library_id(&client, &alice).await;
    mkdir(&client, &alice, "a/b/c").await;
    mkdir(&client, &alice, "z").await;
    put(&client, &alice, "a/b/c/deep.txt", "x").await;

    let mut before = (
        etag(&client, &alice, "a").await,
        etag(&client, &alice, "a/b").await,
        etag(&client, &alice, "z").await,
        root(&client, &alice, &lib).await,
    );

    // Each kind of change deep inside `a` changes `a`, `a/b` and the root,
    // but not the unrelated folder `z`.
    for step in 0..5 {
        match step {
            0 => {
                put(&client, &alice, "a/b/c/deep.txt", "changed").await;
            }
            1 => {
                put(&client, &alice, "a/b/c/new.txt", "new").await;
            }
            2 => rename(&client, &alice, "a/b/c/new.txt", "a/b/c/renamed.txt").await,
            3 => mkdir(&client, &alice, "a/b/c/sub").await,
            _ => {
                let (status, _) = call(
                    &client,
                    &alice,
                    "DELETE",
                    "/api/v1/library/delete?path=a/b/c/renamed.txt",
                    None,
                )
                .await;
                assert_eq!(status, Status::Ok);
            }
        }
        let after = (
            etag(&client, &alice, "a").await,
            etag(&client, &alice, "a/b").await,
            etag(&client, &alice, "z").await,
            root(&client, &alice, &lib).await,
        );
        assert_ne!(after.0, before.0, "a, step {step}");
        assert_ne!(after.1, before.1, "a/b, step {step}");
        assert_eq!(after.2, before.2, "z, step {step}");
        assert_ne!(after.3, before.3, "root, step {step}");
        before = after;
    }

    // Moving something out of `a` into `z` changes both.
    rename(&client, &alice, "a/b/c/deep.txt", "z/deep.txt").await;
    assert_ne!(etag(&client, &alice, "a").await, before.0);
    assert_ne!(etag(&client, &alice, "z").await, before.2);
}

#[tokio::test]
async fn content_hash_is_recorded_on_upload() {
    let tmp = tempfile::tempdir().unwrap();
    let client = test_client(&tmp).await;
    let alice = create_ready_user(&client, "alice", "alice@example.com", &password()).await;
    put(&client, &alice, "a.txt", "hello").await;
    let v = info(&client, &alice, "a.txt").await;
    assert_eq!(v["content_sha256"], sha(b"hello"));

    // By ID and in listings too.
    let id = v["id"].as_str().unwrap();
    let (_, by_id) = call(&client, &alice, "GET", &format!("/api/v1/files/{id}"), None).await;
    assert_eq!(by_id["content_sha256"], sha(b"hello"));
    let (_, list) = call(&client, &alice, "GET", "/api/v1/library/list", None).await;
    assert_eq!(list["entries"][0]["content_sha256"], sha(b"hello"));

    // Folders have none.
    mkdir(&client, &alice, "d").await;
    assert!(info(&client, &alice, "d")
        .await
        .get("content_sha256")
        .is_none());
}

#[tokio::test]
async fn a_file_changed_on_disk_loses_its_hash_until_asked() {
    let tmp = tempfile::tempdir().unwrap();
    let client = test_client(&tmp).await;
    let alice = create_ready_user(&client, "alice", "alice@example.com", &password()).await;
    put(&client, &alice, "a.txt", "hello").await;
    let before = info(&client, &alice, "a.txt").await;
    let id = before["id"].as_str().unwrap().to_string();

    // Put another file's bytes in its place behind IronDrive's back, the way
    // a restore from backup or a sync tool would.
    put(&client, &alice, "b.txt", "replacement").await;
    let lib_dir = std::fs::read_dir(tmp.path().join("data/libraries"))
        .unwrap()
        .next()
        .unwrap()
        .unwrap()
        .path();
    let bytes = std::fs::read(lib_dir.join("b.txt")).unwrap();
    std::fs::write(lib_dir.join("a.txt.tmp-test"), &bytes).unwrap();
    std::fs::rename(lib_dir.join("a.txt.tmp-test"), lib_dir.join("a.txt")).unwrap();

    let after = info(&client, &alice, "a.txt").await;
    assert_ne!(after["etag"], before["etag"]);
    assert!(after.get("content_sha256").is_none(), "{after}");

    // `hash=true` computes and records it.
    let (status, v) = call(
        &client,
        &alice,
        "GET",
        &format!("/api/v1/files/{id}?hash=true"),
        None,
    )
    .await;
    assert_eq!(status, Status::Ok, "{v}");
    assert_eq!(v["content_sha256"], sha(b"replacement"));
    assert_eq!(
        info(&client, &alice, "a.txt").await["content_sha256"],
        sha(b"replacement")
    );

    // Same for a file whose hash was never recorded.
    let pool = client.rocket().state::<DbPool>().unwrap();
    sqlx::query("UPDATE entry_ids SET content_sha256 = NULL, hashed_stamp = NULL")
        .execute(pool)
        .await
        .unwrap();
    assert!(info(&client, &alice, "a.txt")
        .await
        .get("content_sha256")
        .is_none());
    let (_, v) = call(
        &client,
        &alice,
        "GET",
        &format!("/api/v1/files/{id}?hash=true"),
        None,
    )
    .await;
    assert_eq!(v["content_sha256"], sha(b"replacement"));
}

#[tokio::test]
async fn chunked_uploads_report_and_record_the_hash() {
    let tmp = tempfile::tempdir().unwrap();
    let client = page_test_client(&tmp).await;
    let alice = create_ready_user(&client, "alice", "alice@example.com", &password()).await;
    let (status, init) = call(
        &client,
        &alice,
        "POST",
        "/api/v1/library/chunked/init",
        Some(json!({ "path": "big.bin", "total_chunks": 2, "total_bytes": 8_388_609 })),
    )
    .await;
    assert_eq!(status, Status::Ok, "{init}");
    let upload_id = init["upload_id"].as_str().unwrap().to_string();
    let chunk = init["chunk_size_bytes"].as_u64().unwrap() as usize;
    let payload: Vec<u8> = (0..chunk + 1).map(|i| (i % 251) as u8).collect();
    for (i, part) in payload.chunks(chunk).enumerate() {
        let r = client
            .put(format!("/api/v1/library/chunked/upload/{upload_id}/{i}"))
            .header(auth_header(&alice))
            .body(part)
            .dispatch()
            .await;
        assert_eq!(r.status(), Status::Ok);
    }
    let (status, done) = call(
        &client,
        &alice,
        "POST",
        "/api/v1/library/chunked/complete",
        Some(json!({ "upload_id": upload_id })),
    )
    .await;
    assert_eq!(status, Status::Ok, "{done}");
    assert_eq!(done["checksum_sha256"], sha(&payload));
    assert_eq!(
        info(&client, &alice, "big.bin").await["content_sha256"],
        sha(&payload)
    );
}

#[tokio::test]
async fn space_entries_have_etags() {
    let tmp = tempfile::tempdir().unwrap();
    let client = test_client(&tmp).await;
    let alice = create_ready_user(&client, "alice", "alice@example.com", &password()).await;
    let (_, space) = call(
        &client,
        &alice,
        "POST",
        "/api/v1/spaces",
        Some(json!({ "name": "Team" })),
    )
    .await;
    let space_id = space["id"].as_str().unwrap().to_string();
    let (status, _) = raw(
        &client,
        &alice,
        "POST",
        &format!("/api/v1/spaces/{space_id}/files/upload?path=s.txt"),
        "space",
    )
    .await;
    assert_eq!(status, Status::Ok);
    let (_, list) = call(
        &client,
        &alice,
        "GET",
        &format!("/api/v1/spaces/{space_id}/files/list"),
        None,
    )
    .await;
    let entry = &list["entries"][0];
    assert_eq!(entry["etag"].as_str().unwrap().len(), 32);
    assert_eq!(entry["content_sha256"], sha(b"space"));
}
