//! Restoring from the trash brings entry IDs back.

use rocket::http::Status;
use rocket::local::asynchronous::Client;
use rocket::serde::json::serde_json::{json, Value};

use super::id_routes::{call, new_file, new_folder, password, raw, space};
use super::library_fs::{create_ready_user, test_client};
use crate::db::DbPool;

async fn put(client: &Client, token: &str, path: &str, body: &str) {
    let url = format!("/api/v1/library/upload?path={path}");
    let (s, v) = raw(client, token, "POST", &url, body).await;
    assert_eq!(s, Status::Ok, "{v}");
}

async fn mkdir(client: &Client, token: &str, path: &str) {
    let body = json!({ "path": path });
    let (s, v) = call(client, token, "POST", "/api/v1/library/mkdir", Some(body)).await;
    assert_eq!(s, Status::Ok, "{v}");
}

async fn info(client: &Client, token: &str, path: &str) -> Value {
    let url = format!("/api/v1/library/info?path={path}");
    let (s, v) = call(client, token, "GET", &url, None).await;
    assert_eq!(s, Status::Ok, "{v}");
    v
}

/// Move an entry to the trash by ID; returns the trash item's ID.
async fn trash(client: &Client, token: &str, id: &str) -> String {
    let (s, v) = call(
        client,
        token,
        "DELETE",
        &format!("/api/v1/files/{id}"),
        None,
    )
    .await;
    assert_eq!(s, Status::Ok, "{v}");
    v["trash_id"].as_str().unwrap().to_string()
}

async fn restore(client: &Client, token: &str, trash_id: &str) -> Value {
    let url = format!("/api/v1/library/trash/{trash_id}/restore");
    let (s, v) = call(client, token, "POST", &url, None).await;
    assert_eq!(s, Status::Ok, "{v}");
    v
}

async fn cursor(client: &Client, token: &str) -> String {
    let (s, v) = call(client, token, "GET", "/api/v1/changes", None).await;
    assert_eq!(s, Status::Ok, "{v}");
    v["cursor"].as_str().unwrap().to_string()
}

async fn since(client: &Client, token: &str, cursor: &str) -> Vec<Value> {
    let url = format!("/api/v1/changes?cursor={cursor}");
    let (s, v) = call(client, token, "GET", &url, None).await;
    assert_eq!(s, Status::Ok, "{v}");
    v["items"].as_array().unwrap().clone()
}

fn id(v: &Value) -> String {
    v["id"].as_str().unwrap().to_string()
}

async fn parked(client: &Client) -> i64 {
    let pool = client.rocket().state::<DbPool>().unwrap();
    sqlx::query_scalar("SELECT COUNT(*) FROM trash_entry_ids")
        .fetch_one(pool)
        .await
        .unwrap()
}

#[tokio::test]
async fn restore_keeps_ids_of_files_and_folder_contents() {
    let tmp = tempfile::tempdir().unwrap();
    let client = test_client(&tmp).await;
    let alice = create_ready_user(&client, "alice", "alice@example.com", &password()).await;
    put(&client, &alice, "d.txt", "doc").await;
    mkdir(&client, &alice, "dir/sub").await;
    put(&client, &alice, "dir/sub/k.txt", "deep").await;
    let d = info(&client, &alice, "d.txt").await;
    let dir = id(&info(&client, &alice, "dir").await);
    let sub = id(&info(&client, &alice, "dir/sub").await);
    let k = id(&info(&client, &alice, "dir/sub/k.txt").await);
    let library = d["parent_id"].as_str().unwrap().to_string();

    let t_d = trash(&client, &alice, &id(&d)).await;
    let t_dir = trash(&client, &alice, &dir).await;
    assert_eq!(parked(&client).await, 4);
    let (s, _) = call(&client, &alice, "GET", &format!("/api/v1/files/{k}"), None).await;
    assert_eq!(s, Status::NotFound, "a trashed ID doesn't resolve");

    let after_delete = cursor(&client, &alice).await;
    let r = restore(&client, &alice, &t_d).await;
    assert_eq!(r["id"], t_d.as_str());
    assert_eq!(r["path"], "d.txt");
    assert_eq!(r["entry_id"], d["id"]);
    assert_eq!(r["parent_id"], library.as_str());
    assert_eq!(r["id_kept"], true);
    assert_eq!(r["new_ids"], 0);
    let r = restore(&client, &alice, &t_dir).await;
    assert_eq!(r["entry_id"], dir.as_str());
    assert_eq!(r["id_kept"], true);
    assert_eq!(parked(&client).await, 0);

    // Same IDs, same hash, same etag as before the delete.
    assert_eq!(id(&info(&client, &alice, "dir/sub").await), sub);
    assert_eq!(id(&info(&client, &alice, "dir/sub/k.txt").await), k);
    let back = info(&client, &alice, "d.txt").await;
    assert_eq!(back["content_sha256"], d["content_sha256"]);
    assert_eq!(back["etag"], d["etag"]);
    let (s, v) = call(&client, &alice, "GET", &format!("/api/v1/files/{k}"), None).await;
    assert_eq!(s, Status::Ok, "{v}");
    assert_eq!(v["parent_id"], sub.as_str());

    // The feed reports them back as live entries with their old IDs, the
    // folder before what's inside it.
    let items = since(&client, &alice, &after_delete).await;
    let pos = |want: &str| {
        items
            .iter()
            .position(|i| i["id"] == want && i["deleted"] == false)
            .unwrap_or_else(|| panic!("{want} missing from {items:?}"))
    };
    let (pd, pdir, psub, pk) = (
        pos(d["id"].as_str().unwrap()),
        pos(&dir),
        pos(&sub),
        pos(&k),
    );
    assert!(pd < pdir && pdir < psub && psub < pk, "{items:?}");
    assert!(items.iter().all(|i| i["deleted"] == false), "{items:?}");
}

#[tokio::test]
async fn restore_under_another_name_keeps_the_id() {
    let tmp = tempfile::tempdir().unwrap();
    let client = test_client(&tmp).await;
    let alice = create_ready_user(&client, "alice", "alice@example.com", &password()).await;
    put(&client, &alice, "a.txt", "old").await;
    let old = id(&info(&client, &alice, "a.txt").await);
    let t = trash(&client, &alice, &old).await;
    put(&client, &alice, "a.txt", "new").await;
    let new = id(&info(&client, &alice, "a.txt").await);
    assert_ne!(new, old);

    let r = restore(&client, &alice, &t).await;
    assert_eq!(r["path"], "a (restored).txt");
    assert_eq!(r["entry_id"], old.as_str());
    assert_eq!(r["id_kept"], true);
    assert_eq!(id(&info(&client, &alice, "a.txt").await), new);
    assert_eq!(id(&info(&client, &alice, "a%20(restored).txt").await), old);
}

#[tokio::test]
async fn taken_id_gets_a_new_one_and_says_so() {
    let tmp = tempfile::tempdir().unwrap();
    let client = test_client(&tmp).await;
    let alice = create_ready_user(&client, "alice", "alice@example.com", &password()).await;
    mkdir(&client, &alice, "f").await;
    put(&client, &alice, "f/x.txt", "x").await;
    put(&client, &alice, "f/y.txt", "y").await;
    let f = id(&info(&client, &alice, "f").await);
    let x = id(&info(&client, &alice, "f/x.txt").await);
    let y = id(&info(&client, &alice, "f/y.txt").await);
    let t = trash(&client, &alice, &f).await;

    // Something else holds x.txt's old ID by now (only possible through
    // the database, e.g. a restored backup, but the restore must cope).
    let pool = client.rocket().state::<DbPool>().unwrap();
    sqlx::query(
        "INSERT INTO entry_ids (id, target_type, target_id, path, is_dir)
         VALUES (?, 'library', 'elsewhere', 'other.txt', 0)",
    )
    .bind(&x)
    .execute(pool)
    .await
    .unwrap();

    let after_delete = cursor(&client, &alice).await;
    let r = restore(&client, &alice, &t).await;
    assert_eq!(r["entry_id"], f.as_str());
    assert_eq!(r["id_kept"], true);
    assert_eq!(r["new_ids"], 1);
    let x_now = id(&info(&client, &alice, "f/x.txt").await);
    assert_ne!(x_now, x);
    assert_eq!(id(&info(&client, &alice, "f/y.txt").await), y);
    // The new ID is announced too, so a client doesn't have to list.
    let items = since(&client, &alice, &after_delete).await;
    assert!(items.iter().any(|i| i["id"] == x_now.as_str()), "{items:?}");

    // The restored entry's own ID taken.
    put(&client, &alice, "z.txt", "z").await;
    let z = id(&info(&client, &alice, "z.txt").await);
    let t = trash(&client, &alice, &z).await;
    sqlx::query(
        "INSERT INTO entry_ids (id, target_type, target_id, path, is_dir)
         VALUES (?, 'library', 'elsewhere', 'z.txt', 0)",
    )
    .bind(&z)
    .execute(pool)
    .await
    .unwrap();
    let r = restore(&client, &alice, &t).await;
    assert_eq!(r["id_kept"], false);
    assert_eq!(r["new_ids"], 1);
    assert_ne!(r["entry_id"], z.as_str());
    assert_eq!(r["entry_id"], info(&client, &alice, "z.txt").await["id"]);
}

#[tokio::test]
async fn deleting_for_good_drops_the_saved_ids() {
    let tmp = tempfile::tempdir().unwrap();
    let client = test_client(&tmp).await;
    let alice = create_ready_user(&client, "alice", "alice@example.com", &password()).await;
    put(&client, &alice, "a.txt", "a").await;
    put(&client, &alice, "b.txt", "b").await;
    let a = trash(&client, &alice, &id(&info(&client, &alice, "a.txt").await)).await;
    trash(&client, &alice, &id(&info(&client, &alice, "b.txt").await)).await;
    assert_eq!(parked(&client).await, 2);

    let url = format!("/api/v1/library/trash/{a}");
    let (s, _) = call(&client, &alice, "DELETE", &url, None).await;
    assert_eq!(s, Status::NoContent);
    assert_eq!(parked(&client).await, 1);
    let (s, v) = call(&client, &alice, "DELETE", "/api/v1/library/trash", None).await;
    assert_eq!(s, Status::Ok, "{v}");
    assert_eq!(parked(&client).await, 0);
}

#[tokio::test]
async fn space_restore_keeps_ids() {
    let tmp = tempfile::tempdir().unwrap();
    let client = test_client(&tmp).await;
    let alice = create_ready_user(&client, "alice", "alice@example.com", &password()).await;
    let space_id = space(&client, &alice, "Team").await;
    let docs = new_folder(&client, &alice, &space_id, "docs").await;
    let file = new_file(&client, &alice, &docs, "a.txt", "hello").await;

    let t = trash(&client, &alice, &docs).await;
    let url = format!("/api/v1/spaces/{space_id}/trash/{t}/restore");
    let (s, r) = call(&client, &alice, "POST", &url, None).await;
    assert_eq!(s, Status::Ok, "{r}");
    assert_eq!(r["entry_id"], docs.as_str());
    assert_eq!(r["parent_id"], space_id.as_str());
    assert_eq!(r["id_kept"], true);
    let (s, v) = call(
        &client,
        &alice,
        "GET",
        &format!("/api/v1/files/{file}"),
        None,
    )
    .await;
    assert_eq!(s, Status::Ok, "{v}");
    assert_eq!(v["path"], "docs/a.txt");
}
