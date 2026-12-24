//! ID-based routes for space entries, creating entries by parent ID, and IDs
//! in the responses of the path-based write routes.

use rocket::http::{ContentType, Status};
use rocket::local::asynchronous::Client;
use rocket::serde::json::serde_json::{self, json, Value};

use super::library_fs::{auth_header, create_ready_user, test_client};
use super::page_routes::page_test_client;

pub(super) fn password() -> String {
    format!("pw-{}", uuid::Uuid::new_v4())
}

pub(super) async fn call(
    client: &Client,
    token: &str,
    method: &str,
    url: &str,
    body: Option<Value>,
) -> (Status, Value) {
    let mut req = match method {
        "DELETE" => client.delete(url.to_string()),
        "POST" => client.post(url.to_string()),
        "PUT" => client.put(url.to_string()),
        _ => client.get(url.to_string()),
    }
    .header(auth_header(token));
    if let Some(b) = body {
        req = req.header(ContentType::JSON).body(b.to_string());
    }
    let r = req.dispatch().await;
    let status = r.status();
    let text = r.into_string().await.unwrap_or_default();
    (status, serde_json::from_str(&text).unwrap_or(Value::Null))
}

pub(super) async fn raw(
    client: &Client,
    token: &str,
    method: &str,
    url: &str,
    body: &str,
) -> (Status, Value) {
    let req = match method {
        "PUT" => client.put(url.to_string()),
        _ => client.post(url.to_string()),
    };
    let r = req.header(auth_header(token)).body(body).dispatch().await;
    let status = r.status();
    let text = r.into_string().await.unwrap_or_default();
    (status, serde_json::from_str(&text).unwrap_or(Value::Null))
}

async fn download(client: &Client, token: &str, id: &str) -> String {
    let r = client
        .get(format!("/api/v1/files/{id}/download"))
        .header(auth_header(token))
        .dispatch()
        .await;
    assert_eq!(r.status(), Status::Ok);
    r.into_string().await.unwrap()
}

pub(super) async fn space(client: &Client, token: &str, name: &str) -> String {
    let (status, v) = call(
        client,
        token,
        "POST",
        "/api/v1/spaces",
        Some(json!({ "name": name })),
    )
    .await;
    assert_eq!(status, Status::Ok, "{v}");
    v["id"].as_str().unwrap().to_string()
}

async fn grant(client: &Client, token: &str, space_id: &str, user: &str, permission: &str) {
    let (status, v) = call(
        client,
        token,
        "POST",
        &format!("/api/v1/spaces/{space_id}/access/user"),
        Some(json!({ "username": user, "permission": permission })),
    )
    .await;
    assert_eq!(status, Status::Ok, "{v}");
}

pub(super) async fn new_folder(client: &Client, token: &str, parent: &str, name: &str) -> String {
    let (status, v) = call(
        client,
        token,
        "POST",
        &format!("/api/v1/files/{parent}/folders"),
        Some(json!({ "name": name })),
    )
    .await;
    assert_eq!(status, Status::Ok, "{v}");
    assert_eq!(v["name"], name);
    assert_eq!(v["is_dir"], true);
    assert_eq!(v["parent_id"], parent);
    v["id"].as_str().unwrap().to_string()
}

pub(super) async fn new_file(
    client: &Client,
    token: &str,
    parent: &str,
    name: &str,
    body: &str,
) -> String {
    let (status, v) = raw(
        client,
        token,
        "POST",
        &format!("/api/v1/files/{parent}/upload?name={name}"),
        body,
    )
    .await;
    assert_eq!(status, Status::Ok, "{v}");
    assert_eq!(v["parent_id"], parent);
    v["id"].as_str().unwrap().to_string()
}

#[tokio::test]
async fn space_entries_by_id() {
    let tmp = tempfile::tempdir().unwrap();
    let client = test_client(&tmp).await;
    let alice = create_ready_user(&client, "alice", "alice@example.com", &password()).await;
    let space_id = space(&client, &alice, "Team").await;

    // The space ID addresses its root.
    let docs = new_folder(&client, &alice, &space_id, "docs").await;
    let file = new_file(&client, &alice, &docs, "a.txt", "hello").await;

    let (status, list) = call(
        &client,
        &alice,
        "GET",
        &format!("/api/v1/files/{space_id}/list"),
        None,
    )
    .await;
    assert_eq!(status, Status::Ok);
    assert_eq!(list["entries"][0]["id"], docs.as_str());

    // Same IDs as the path-based space listing.
    let (_, by_path) = call(
        &client,
        &alice,
        "GET",
        &format!("/api/v1/spaces/{space_id}/files/list?path=docs"),
        None,
    )
    .await;
    assert_eq!(by_path["entries"][0]["id"], file.as_str());

    let (status, info) = call(
        &client,
        &alice,
        "GET",
        &format!("/api/v1/files/{file}"),
        None,
    )
    .await;
    assert_eq!(status, Status::Ok);
    assert_eq!(info["path"], "docs/a.txt");
    assert_eq!(download(&client, &alice, &file).await, "hello");

    // Rename and move inside the space keep the ID.
    let other = new_folder(&client, &alice, &space_id, "other").await;
    let (status, v) = call(
        &client,
        &alice,
        "POST",
        &format!("/api/v1/files/{file}/rename"),
        Some(json!({ "name": "b.txt", "parent_id": other })),
    )
    .await;
    assert_eq!(status, Status::Ok, "{v}");
    assert_eq!(v["new_path"], "other/b.txt");
    assert_eq!(v["id"], file.as_str());
    let (_, info) = call(
        &client,
        &alice,
        "GET",
        &format!("/api/v1/files/{file}"),
        None,
    )
    .await;
    assert_eq!(info["parent_id"], other.as_str());

    // No moves between the library and a space.
    let lib_folder = {
        let (status, v) = call(
            &client,
            &alice,
            "POST",
            "/api/v1/library/mkdir",
            Some(json!({ "path": "mine" })),
        )
        .await;
        assert_eq!(status, Status::Ok);
        v["id"]
            .as_str()
            .expect("mkdir returns the folder id")
            .to_string()
    };
    let (status, _) = call(
        &client,
        &alice,
        "POST",
        &format!("/api/v1/files/{file}/rename"),
        Some(json!({ "parent_id": lib_folder })),
    )
    .await;
    assert_eq!(status, Status::UnprocessableEntity);

    // Trash, then the ID is gone.
    let (status, v) = call(
        &client,
        &alice,
        "DELETE",
        &format!("/api/v1/files/{file}"),
        None,
    )
    .await;
    assert_eq!(status, Status::Ok);
    assert!(v["trash_id"].is_string());
    let (status, _) = call(
        &client,
        &alice,
        "GET",
        &format!("/api/v1/files/{file}"),
        None,
    )
    .await;
    assert_eq!(status, Status::NotFound);

    // The space root can't be deleted or renamed.
    let (status, _) = call(
        &client,
        &alice,
        "DELETE",
        &format!("/api/v1/files/{space_id}"),
        None,
    )
    .await;
    assert_eq!(status, Status::UnprocessableEntity);
}

#[tokio::test]
async fn space_ids_follow_space_permissions() {
    let tmp = tempfile::tempdir().unwrap();
    let client = test_client(&tmp).await;
    let alice = create_ready_user(&client, "alice", "alice@example.com", &password()).await;
    let bob = create_ready_user(&client, "bob", "bob@example.com", &password()).await;
    let carol = create_ready_user(&client, "carol", "carol@example.com", &password()).await;
    let space_id = space(&client, &alice, "Team").await;
    let file = new_file(&client, &alice, &space_id, "a.txt", "x").await;
    grant(&client, &alice, &space_id, "bob", "read").await;
    grant(&client, &alice, &space_id, "carol", "write").await;

    // Not a member: looks like an unknown ID.
    let dave = create_ready_user(&client, "dave", "dave@example.com", &password()).await;
    for url in [
        format!("/api/v1/files/{file}"),
        format!("/api/v1/files/{space_id}/list"),
    ] {
        let (status, _) = call(&client, &dave, "GET", &url, None).await;
        assert_eq!(status, Status::NotFound, "{url}");
    }

    // Readers can read but not write.
    assert_eq!(download(&client, &bob, &file).await, "x");
    let (status, _) = call(
        &client,
        &bob,
        "DELETE",
        &format!("/api/v1/files/{file}"),
        None,
    )
    .await;
    assert_eq!(status, Status::Forbidden);
    let (status, _) = raw(
        &client,
        &bob,
        "PUT",
        &format!("/api/v1/files/{file}/content"),
        "y",
    )
    .await;
    assert_eq!(status, Status::Forbidden);
    let (status, _) = call(
        &client,
        &bob,
        "POST",
        &format!("/api/v1/files/{space_id}/folders"),
        Some(json!({ "name": "nope" })),
    )
    .await;
    assert_eq!(status, Status::Forbidden);

    // Writers can write, but only admins skip the trash.
    let (status, _) = raw(
        &client,
        &carol,
        "PUT",
        &format!("/api/v1/files/{file}/content"),
        "by carol",
    )
    .await;
    assert_eq!(status, Status::Ok);
    assert_eq!(download(&client, &alice, &file).await, "by carol");
    let (status, _) = call(
        &client,
        &carol,
        "DELETE",
        &format!("/api/v1/files/{file}?permanent=true"),
        None,
    )
    .await;
    assert_eq!(status, Status::Forbidden);
    let (status, _) = call(
        &client,
        &alice,
        "DELETE",
        &format!("/api/v1/files/{file}?permanent=true"),
        None,
    )
    .await;
    assert_eq!(status, Status::Ok);
}

#[tokio::test]
async fn create_and_replace_by_id() {
    let tmp = tempfile::tempdir().unwrap();
    let client = test_client(&tmp).await;
    let alice = create_ready_user(&client, "alice", "alice@example.com", &password()).await;
    let (_, v) = call(
        &client,
        &alice,
        "POST",
        "/api/v1/library/mkdir",
        Some(json!({ "path": "docs" })),
    )
    .await;
    let docs = v["id"].as_str().expect("mkdir returns id").to_string();

    let file = new_file(&client, &alice, &docs, "notes.txt", "one").await;
    let (_, info) = call(
        &client,
        &alice,
        "GET",
        &format!("/api/v1/files/{file}"),
        None,
    )
    .await;
    assert_eq!(info["path"], "docs/notes.txt");

    // Replacing content keeps the ID; the old content goes to the trash.
    let (status, v) = raw(
        &client,
        &alice,
        "PUT",
        &format!("/api/v1/files/{file}/content"),
        "two",
    )
    .await;
    assert_eq!(status, Status::Ok, "{v}");
    assert_eq!(v["id"], file.as_str());
    assert_eq!(v["parent_id"], docs.as_str());
    assert_eq!(download(&client, &alice, &file).await, "two");
    let (_, trash) = call(&client, &alice, "GET", "/api/v1/library/trash", None).await;
    assert_eq!(trash.as_array().unwrap().len(), 1);

    // Folders can't take content, files can't hold children.
    let (status, _) = raw(
        &client,
        &alice,
        "PUT",
        &format!("/api/v1/files/{docs}/content"),
        "x",
    )
    .await;
    assert_eq!(status, Status::BadRequest);
    let (status, _) = raw(
        &client,
        &alice,
        "POST",
        &format!("/api/v1/files/{file}/upload?name=x.txt"),
        "x",
    )
    .await;
    assert_eq!(status, Status::UnprocessableEntity);
    let (status, _) = call(
        &client,
        &alice,
        "POST",
        &format!("/api/v1/files/{file}/folders"),
        Some(json!({ "name": "x" })),
    )
    .await;
    assert_eq!(status, Status::UnprocessableEntity);

    // Bad names, and a folder name that's taken.
    for bad in ["", "..", "a/b"] {
        let (status, _) = call(
            &client,
            &alice,
            "POST",
            &format!("/api/v1/files/{docs}/folders"),
            Some(json!({ "name": bad })),
        )
        .await;
        assert_eq!(status, Status::UnprocessableEntity, "{bad:?}");
    }
    let (status, _) = call(
        &client,
        &alice,
        "POST",
        &format!("/api/v1/files/{docs}/folders"),
        Some(json!({ "name": "notes.txt" })),
    )
    .await;
    assert_eq!(status, Status::Conflict);
}

#[tokio::test]
async fn path_routes_return_ids() {
    let tmp = tempfile::tempdir().unwrap();
    let client = test_client(&tmp).await;
    let alice = create_ready_user(&client, "alice", "alice@example.com", &password()).await;

    let (_, dir) = call(
        &client,
        &alice,
        "POST",
        "/api/v1/library/mkdir",
        Some(json!({ "path": "a" })),
    )
    .await;
    let (status, up) = raw(
        &client,
        &alice,
        "POST",
        "/api/v1/library/upload?path=a/f.txt",
        "x",
    )
    .await;
    assert_eq!(status, Status::Ok);
    assert_eq!(up["parent_id"], dir["id"]);
    let (_, info) = call(
        &client,
        &alice,
        "GET",
        "/api/v1/library/info?path=a/f.txt",
        None,
    )
    .await;
    assert_eq!(info["id"], up["id"]);

    let (status, ren) = call(
        &client,
        &alice,
        "POST",
        "/api/v1/library/rename",
        Some(json!({ "old_path": "a", "new_path": "b" })),
    )
    .await;
    assert_eq!(status, Status::Ok);
    assert_eq!(ren["id"], dir["id"]);

    // Spaces too.
    let space_id = space(&client, &alice, "Team").await;
    let (_, sdir) = call(
        &client,
        &alice,
        "POST",
        &format!("/api/v1/spaces/{space_id}/files/mkdir"),
        Some(json!({ "path": "s" })),
    )
    .await;
    assert!(sdir["id"].is_string());
    let (status, sup) = raw(
        &client,
        &alice,
        "POST",
        &format!("/api/v1/spaces/{space_id}/files/upload?path=s/f.txt"),
        "x",
    )
    .await;
    assert_eq!(status, Status::Ok);
    assert_eq!(sup["parent_id"], sdir["id"]);
    let (_, sren) = call(
        &client,
        &alice,
        "POST",
        &format!("/api/v1/spaces/{space_id}/files/rename"),
        Some(json!({ "old_path": "s/f.txt", "new_path": "s/g.txt" })),
    )
    .await;
    assert_eq!(sren["id"], sup["id"]);
}

#[tokio::test]
async fn chunked_upload_by_parent_id_and_by_file_id() {
    let tmp = tempfile::tempdir().unwrap();
    let client = page_test_client(&tmp).await;
    let alice = create_ready_user(&client, "alice", "alice@example.com", &password()).await;
    let (_, dir) = call(
        &client,
        &alice,
        "POST",
        "/api/v1/library/mkdir",
        Some(json!({ "path": "big" })),
    )
    .await;
    let dir_id = dir["id"].as_str().unwrap().to_string();

    let (status, init) = call(
        &client,
        &alice,
        "POST",
        "/api/v1/library/chunked/init",
        Some(json!({
            "parent_id": dir_id,
            "name": "large.bin",
            "total_chunks": 2,
            "total_bytes": 8_388_609,
        })),
    )
    .await;
    assert_eq!(status, Status::Ok, "{init}");
    let upload_id = init["upload_id"].as_str().unwrap().to_string();
    let chunk = init["chunk_size_bytes"].as_u64().unwrap() as usize;
    let payload = vec![7u8; chunk + 1];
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
    assert_eq!(done["path"], "big/large.bin");
    assert_eq!(done["parent_id"], dir_id.as_str());
    let file_id = done["id"].as_str().unwrap().to_string();

    // `id` targets the existing file; a folder ID there is refused.
    let (status, again) = call(
        &client,
        &alice,
        "POST",
        "/api/v1/library/chunked/init",
        Some(json!({ "id": file_id, "total_chunks": 2, "total_bytes": 8_388_609 })),
    )
    .await;
    assert_eq!(status, Status::Ok, "{again}");
    let (status, _) = call(
        &client,
        &alice,
        "POST",
        "/api/v1/library/chunked/init",
        Some(json!({ "id": dir_id, "total_chunks": 2, "total_bytes": 8_388_609 })),
    )
    .await;
    assert_eq!(status, Status::BadRequest);
    let (status, _) = call(
        &client,
        &alice,
        "POST",
        "/api/v1/library/chunked/init",
        Some(json!({ "parent_id": dir_id, "total_chunks": 2, "total_bytes": 8_388_609 })),
    )
    .await;
    assert_eq!(status, Status::UnprocessableEntity, "name is required");
}
