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

async fn send(
    client: &Client,
    token: &str,
    method: &str,
    url: &str,
    body: Option<Value>,
) -> (Status, String) {
    let mut req = match method {
        "DELETE" => client.delete(url.to_string()),
        "POST" => client.post(url.to_string()),
        _ => client.get(url.to_string()),
    }
    .header(auth_header(token));
    if let Some(b) = body {
        req = req.header(ContentType::JSON).body(b.to_string());
    }
    let r = req.dispatch().await;
    let status = r.status();
    (status, r.into_string().await.unwrap_or_default())
}

#[tokio::test]
async fn routes_by_id_info_list_download() {
    let tmp = tempfile::tempdir().unwrap();
    let client = test_client(&tmp).await;
    let token = create_ready_user(&client, "alice", "alice@example.com", &random_password()).await;
    mkdir(&client, &token, "docs").await;
    upload(&client, &token, "docs/a.txt", "hello").await;
    let folder = id_at(&client, &token, "docs").await;
    let file = id_at(&client, &token, "docs/a.txt").await;

    let info = get_json(&client, &token, &format!("/api/v1/files/{file}")).await;
    assert_eq!(info["name"], "a.txt");
    assert_eq!(info["id"], file.as_str());

    let list = get_json(&client, &token, &format!("/api/v1/files/{folder}/list")).await;
    assert_eq!(list["entries"][0]["id"], file.as_str());

    let (status, body) = send(
        &client,
        &token,
        "GET",
        &format!("/api/v1/files/{file}/download"),
        None,
    )
    .await;
    assert_eq!(status, Status::Ok);
    assert_eq!(body, "hello");

    // Wrong kind of ID for the operation.
    let (status, _) = send(
        &client,
        &token,
        "GET",
        &format!("/api/v1/files/{file}/list"),
        None,
    )
    .await;
    assert_eq!(status, Status::BadRequest);
    let (status, _) = send(
        &client,
        &token,
        "GET",
        &format!("/api/v1/files/{folder}/download"),
        None,
    )
    .await;
    assert_eq!(status, Status::BadRequest);

    // The library ID lists the root.
    let root = get_json(&client, &token, "/api/v1/library/list").await;
    let lib_id = root["entries"][0]["parent_id"].as_str().unwrap();
    let top = get_json(&client, &token, &format!("/api/v1/files/{lib_id}/list")).await;
    assert_eq!(top["entries"][0]["id"], folder.as_str());

    let (status, _) = send(&client, &token, "GET", "/api/v1/files/not-an-id", None).await;
    assert_eq!(status, Status::NotFound);
}

#[tokio::test]
async fn rename_and_move_by_id_keep_the_id() {
    let tmp = tempfile::tempdir().unwrap();
    let client = test_client(&tmp).await;
    let token = create_ready_user(&client, "alice", "alice@example.com", &random_password()).await;
    mkdir(&client, &token, "src").await;
    mkdir(&client, &token, "dst").await;
    upload(&client, &token, "src/a.txt", "x").await;
    let file = id_at(&client, &token, "src/a.txt").await;
    let dst = id_at(&client, &token, "dst").await;

    let url = format!("/api/v1/files/{file}/rename");
    let (status, _) = send(
        &client,
        &token,
        "POST",
        &url,
        Some(json!({ "name": "b.txt" })),
    )
    .await;
    assert_eq!(status, Status::Ok);
    assert_eq!(id_at(&client, &token, "src/b.txt").await, file);

    let (status, body) = send(
        &client,
        &token,
        "POST",
        &url,
        Some(json!({ "parent_id": dst })),
    )
    .await;
    assert_eq!(status, Status::Ok, "{body}");
    assert_eq!(id_at(&client, &token, "dst/b.txt").await, file);

    let (status, _) = send(
        &client,
        &token,
        "POST",
        &url,
        Some(json!({ "name": "a/b", "parent_id": dst })),
    )
    .await;
    assert_eq!(status, Status::UnprocessableEntity);
    // A file is not a destination folder.
    let (status, _) = send(
        &client,
        &token,
        "POST",
        &url,
        Some(json!({ "parent_id": file })),
    )
    .await;
    assert_eq!(status, Status::UnprocessableEntity);
}

#[tokio::test]
async fn delete_by_id_and_other_users_ids() {
    let tmp = tempfile::tempdir().unwrap();
    let client = test_client(&tmp).await;
    let alice = create_ready_user(&client, "alice", "alice@example.com", &random_password()).await;
    let bob = create_ready_user(&client, "bob", "bob@example.com", &random_password()).await;
    upload(&client, &alice, "a.txt", "x").await;
    let file = id_at(&client, &alice, "a.txt").await;

    // Another user's ID looks like any unknown ID.
    let (status, _) = send(&client, &bob, "GET", &format!("/api/v1/files/{file}"), None).await;
    assert_eq!(status, Status::NotFound);
    let (status, _) = send(
        &client,
        &bob,
        "DELETE",
        &format!("/api/v1/files/{file}"),
        None,
    )
    .await;
    assert_eq!(status, Status::NotFound);

    let (status, body) = send(
        &client,
        &alice,
        "DELETE",
        &format!("/api/v1/files/{file}"),
        None,
    )
    .await;
    assert_eq!(status, Status::Ok);
    assert!(body.contains("trash_id"));
    let (status, _) = send(
        &client,
        &alice,
        "GET",
        &format!("/api/v1/files/{file}"),
        None,
    )
    .await;
    assert_eq!(status, Status::NotFound);

    // The entry is gone from the listing.
    let root = get_json(&client, &alice, "/api/v1/library/list").await;
    assert!(root["entries"].as_array().unwrap().is_empty());
}
