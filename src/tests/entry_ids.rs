//! Stable file and folder IDs in the API: they appear in listings, follow
//! renames and moves, and are dropped when the entry is deleted.

use rocket::http::{ContentType, Status};
use rocket::local::asynchronous::Client;
use rocket::serde::json::serde_json::{self, json, Value};

use super::library_fs::{auth_header, create_ready_user, test_client};

/// A throwaway password, different on every run.
fn random_password() -> String {
    format!("pw-{}", uuid::Uuid::new_v4())
}

async fn upload(client: &Client, token: &str, path: &str, body: &str) {
    let r = client
        .post(format!("/api/v1/library/upload?path={path}"))
        .header(auth_header(token))
        .body(body)
        .dispatch()
        .await;
    assert_eq!(r.status(), Status::Ok);
}

async fn mkdir(client: &Client, token: &str, path: &str) {
    let r = client
        .post("/api/v1/library/mkdir")
        .header(auth_header(token))
        .header(ContentType::JSON)
        .body(json!({ "path": path }).to_string())
        .dispatch()
        .await;
    assert_eq!(r.status(), Status::Ok);
}

async fn rename(client: &Client, token: &str, old: &str, new: &str) {
    let r = client
        .post("/api/v1/library/rename")
        .header(auth_header(token))
        .header(ContentType::JSON)
        .body(json!({ "old_path": old, "new_path": new }).to_string())
        .dispatch()
        .await;
    assert_eq!(r.status(), Status::Ok);
}

async fn get_json(client: &Client, token: &str, url: &str) -> Value {
    let r = client
        .get(url.to_string())
        .header(auth_header(token))
        .dispatch()
        .await;
    assert_eq!(r.status(), Status::Ok, "GET {url}");
    serde_json::from_str(&r.into_string().await.unwrap()).unwrap()
}

/// `id` of the entry at `path` according to `info`.
async fn id_at(client: &Client, token: &str, path: &str) -> String {
    let v = get_json(client, token, &format!("/api/v1/library/info?path={path}")).await;
    v["id"].as_str().expect("entry has an id").to_string()
}

#[tokio::test]
async fn listing_returns_ids_and_parent_ids() {
    let tmp = tempfile::tempdir().unwrap();
    let client = test_client(&tmp).await;
    let token = create_ready_user(&client, "alice", "alice@example.com", &random_password()).await;
    mkdir(&client, &token, "docs").await;
    upload(&client, &token, "docs/a.txt", "a").await;
    upload(&client, &token, "top.txt", "t").await;

    let root = get_json(&client, &token, "/api/v1/library/list").await;
    let entries = root["entries"].as_array().unwrap();
    let docs = entries.iter().find(|e| e["name"] == "docs").unwrap();
    let top = entries.iter().find(|e| e["name"] == "top.txt").unwrap();
    assert!(docs["id"].is_string());
    assert_ne!(docs["id"], top["id"]);
    // Top-level entries share one parent: the library root.
    assert_eq!(docs["parent_id"], top["parent_id"]);
    assert!(docs["parent_id"].is_string());

    let inner = get_json(&client, &token, "/api/v1/library/list?path=docs").await;
    let a = &inner["entries"][0];
    assert_eq!(a["name"], "a.txt");
    assert_eq!(a["parent_id"], docs["id"]);

    // Same IDs on the next call, and from `info`.
    let again = get_json(&client, &token, "/api/v1/library/list").await;
    let docs_again = again["entries"]
        .as_array()
        .unwrap()
        .iter()
        .find(|e| e["name"] == "docs")
        .unwrap();
    assert_eq!(docs_again["id"], docs["id"]);
    assert_eq!(
        id_at(&client, &token, "docs/a.txt").await,
        a["id"].as_str().unwrap()
    );
}

#[tokio::test]
async fn id_survives_rename_and_overwrite() {
    let tmp = tempfile::tempdir().unwrap();
    let client = test_client(&tmp).await;
    let token = create_ready_user(&client, "alice", "alice@example.com", &random_password()).await;
    upload(&client, &token, "old.txt", "one").await;
    let before = id_at(&client, &token, "old.txt").await;

    upload(&client, &token, "old.txt", "two, overwritten").await;
    assert_eq!(id_at(&client, &token, "old.txt").await, before);

    rename(&client, &token, "old.txt", "new.txt").await;
    assert_eq!(id_at(&client, &token, "new.txt").await, before);
}

#[tokio::test]
async fn ids_follow_a_folder_and_its_contents() {
    let tmp = tempfile::tempdir().unwrap();
    let client = test_client(&tmp).await;
    let token = create_ready_user(&client, "alice", "alice@example.com", &random_password()).await;
    mkdir(&client, &token, "a/b").await;
    upload(&client, &token, "a/b/f.txt", "x").await;
    // A sibling whose name starts like the folder must not be touched.
    upload(&client, &token, "a2.txt", "y").await;
    let folder = id_at(&client, &token, "a").await;
    let nested = id_at(&client, &token, "a/b").await;
    let file = id_at(&client, &token, "a/b/f.txt").await;
    let sibling = id_at(&client, &token, "a2.txt").await;

    rename(&client, &token, "a", "moved/renamed").await;

    assert_eq!(id_at(&client, &token, "moved/renamed").await, folder);
    assert_eq!(id_at(&client, &token, "moved/renamed/b").await, nested);
    assert_eq!(id_at(&client, &token, "moved/renamed/b/f.txt").await, file);
    assert_eq!(id_at(&client, &token, "a2.txt").await, sibling);

    // The file's parent is the (renamed) folder, not the old one.
    let info = get_json(
        &client,
        &token,
        "/api/v1/library/info?path=moved/renamed/b/f.txt",
    )
    .await;
    assert_eq!(info["parent_id"], nested);
}

#[tokio::test]
async fn deleted_entries_do_not_keep_their_id() {
    let tmp = tempfile::tempdir().unwrap();
    let client = test_client(&tmp).await;
    let token = create_ready_user(&client, "alice", "alice@example.com", &random_password()).await;
    upload(&client, &token, "gone.txt", "x").await;
    let first = id_at(&client, &token, "gone.txt").await;

    let r = client
        .delete("/api/v1/library/delete?path=gone.txt&permanent=true")
        .header(auth_header(&token))
        .dispatch()
        .await;
    assert_eq!(r.status(), Status::Ok);
    upload(&client, &token, "gone.txt", "again").await;
    assert_ne!(id_at(&client, &token, "gone.txt").await, first);

    // Moving to the trash drops it too.
    let second = id_at(&client, &token, "gone.txt").await;
    let r = client
        .delete("/api/v1/library/delete?path=gone.txt")
        .header(auth_header(&token))
        .dispatch()
        .await;
    assert_eq!(r.status(), Status::Ok);
    upload(&client, &token, "gone.txt", "third").await;
    assert_ne!(id_at(&client, &token, "gone.txt").await, second);
}

#[tokio::test]
async fn replacing_a_file_with_a_folder_gets_a_new_id() {
    let tmp = tempfile::tempdir().unwrap();
    let client = test_client(&tmp).await;
    let token = create_ready_user(&client, "alice", "alice@example.com", &random_password()).await;
    upload(&client, &token, "thing", "x").await;
    let file_id = id_at(&client, &token, "thing").await;

    // Removed behind the API's back, e.g. by a restore from backup.
    let lib_dir = tmp.path().join("data/libraries");
    let user_dir = std::fs::read_dir(&lib_dir)
        .unwrap()
        .next()
        .unwrap()
        .unwrap()
        .path();
    std::fs::remove_file(user_dir.join("thing")).unwrap();
    std::fs::create_dir(user_dir.join("thing")).unwrap();

    assert_ne!(id_at(&client, &token, "thing").await, file_id);
}
