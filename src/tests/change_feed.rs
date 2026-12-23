//! Change feed for sync clients (#98).

use std::time::{Duration, Instant};

use rocket::http::Status;
use rocket::local::asynchronous::Client;
use rocket::serde::json::serde_json::{json, Value};

use super::id_routes::{call, password, raw};
use super::library_fs::{create_ready_user, test_client};
use crate::db::DbPool;
use crate::services::changes;
use crate::services::crypto_service::sha256_bytes;

async fn start(client: &Client, token: &str) -> String {
    let (s, v) = call(client, token, "GET", "/api/v1/changes", None).await;
    assert_eq!(s, Status::Ok, "{v}");
    assert_eq!(v["items"], json!([]));
    assert_eq!(v["has_more"], false);
    v["cursor"].as_str().unwrap().to_string()
}

async fn feed(client: &Client, token: &str, query: &str) -> Value {
    let (s, v) = call(
        client,
        token,
        "GET",
        &format!("/api/v1/changes?{query}"),
        None,
    )
    .await;
    assert_eq!(s, Status::Ok, "{v}");
    v
}

async fn since(client: &Client, token: &str, cursor: &str) -> Value {
    feed(client, token, &format!("cursor={cursor}")).await
}

fn items(v: &Value) -> &Vec<Value> {
    v["items"].as_array().unwrap()
}

/// Live entry items whose entry is called `name`.
fn named<'a>(v: &'a Value, name: &str) -> Vec<&'a Value> {
    items(v)
        .iter()
        .filter(|i| i["type"] == "entry" && i["entry"]["name"] == name)
        .collect()
}

fn one<'a>(v: &'a Value, name: &str) -> &'a Value {
    let found = named(v, name);
    assert_eq!(found.len(), 1, "{name} in {v}");
    found[0]
}

fn position(v: &Value, name: &str) -> usize {
    items(v)
        .iter()
        .position(|i| i["entry"]["name"] == name)
        .unwrap_or_else(|| panic!("{name} missing from {v}"))
}

async fn put(client: &Client, token: &str, path: &str, body: &str) -> Value {
    let (s, v) = raw(
        client,
        token,
        "POST",
        &format!("/api/v1/library/upload?path={path}"),
        body,
    )
    .await;
    assert_eq!(s, Status::Ok, "{v}");
    v
}

async fn mkdir(client: &Client, token: &str, path: &str) {
    let (s, v) = call(
        client,
        token,
        "POST",
        "/api/v1/library/mkdir",
        Some(json!({ "path": path })),
    )
    .await;
    assert_eq!(s, Status::Ok, "{v}");
}

async fn info(client: &Client, token: &str, path: &str) -> Value {
    let (s, v) = call(
        client,
        token,
        "GET",
        &format!("/api/v1/library/info?path={path}"),
        None,
    )
    .await;
    assert_eq!(s, Status::Ok, "{v}");
    v
}

async fn delete(client: &Client, token: &str, path: &str, permanent: bool) {
    let (s, v) = call(
        client,
        token,
        "DELETE",
        &format!("/api/v1/library/delete?path={path}&permanent={permanent}"),
        None,
    )
    .await;
    assert_eq!(s, Status::Ok, "{v}");
}

async fn ready(client: &Client, name: &str) -> String {
    create_ready_user(client, name, &format!("{name}@example.com"), &password()).await
}

#[tokio::test]
async fn new_files_and_folders_show_up_with_their_details() {
    let tmp = tempfile::tempdir().unwrap();
    let client = test_client(&tmp).await;
    let alice = ready(&client, "alice").await;

    let cursor = start(&client, &alice).await;
    mkdir(&client, &alice, "a/b").await;
    put(&client, &alice, "a/b/f.txt", "hello").await;

    let v = since(&client, &alice, &cursor).await;
    assert_eq!(v["has_more"], false);
    let a = one(&v, "a");
    let b = one(&v, "b");
    let f = one(&v, "f.txt");
    // Folders created on the way come first, so a client can place each one.
    assert!(position(&v, "a") < position(&v, "b"));
    assert!(position(&v, "b") < position(&v, "f.txt"));
    assert_eq!(a["target_type"], "library");
    assert_eq!(a["entry"]["parent_id"], a["target_id"]);
    assert_eq!(b["entry"]["parent_id"], a["id"]);
    assert_eq!(f["entry"]["parent_id"], b["id"]);
    assert_eq!(f["deleted"], false);
    assert!(f.get("locked").is_none(), "{f}");
    assert_eq!(f["entry"]["id"], f["id"]);
    assert_eq!(f["entry"]["path"], "a/b/f.txt");
    assert_eq!(f["entry"]["size"], 5);
    assert_eq!(
        f["entry"]["content_sha256"],
        hex::encode(sha256_bytes(b"hello"))
    );
    let now = info(&client, &alice, "a/b/f.txt").await;
    assert_eq!(f["entry"]["etag"], now["etag"]);
    assert_eq!(f["id"], now["id"]);

    // Nothing new after the returned cursor.
    let next = v["cursor"].as_str().unwrap();
    assert_eq!(items(&since(&client, &alice, next).await).len(), 0);
}

#[tokio::test]
async fn each_entry_appears_once_as_it_is_now() {
    let tmp = tempfile::tempdir().unwrap();
    let client = test_client(&tmp).await;
    let alice = ready(&client, "alice").await;
    put(&client, &alice, "x.txt", "1").await;
    let id = info(&client, &alice, "x.txt").await["id"].clone();

    let cursor = start(&client, &alice).await;
    put(&client, &alice, "x.txt", "22").await;
    put(&client, &alice, "x.txt", "333").await;
    let (s, v) = call(
        &client,
        &alice,
        "POST",
        "/api/v1/library/rename",
        Some(json!({ "old_path": "x.txt", "new_path": "y.txt" })),
    )
    .await;
    assert_eq!(s, Status::Ok, "{v}");

    let v = since(&client, &alice, &cursor).await;
    let for_id: Vec<_> = items(&v).iter().filter(|i| i["id"] == id).collect();
    assert_eq!(for_id.len(), 1, "{v}");
    assert_eq!(for_id[0]["entry"]["name"], "y.txt");
    assert_eq!(for_id[0]["entry"]["size"], 3);
    assert!(named(&v, "x.txt").is_empty(), "{v}");
}

#[tokio::test]
async fn deletes_trash_and_restores() {
    let tmp = tempfile::tempdir().unwrap();
    let client = test_client(&tmp).await;
    let alice = ready(&client, "alice").await;
    put(&client, &alice, "d.txt", "doc").await;
    mkdir(&client, &alice, "dir/sub").await;
    put(&client, &alice, "dir/sub/k.txt", "deep").await;
    let d = info(&client, &alice, "d.txt").await["id"].clone();
    let dir = info(&client, &alice, "dir").await["id"].clone();
    let k = info(&client, &alice, "dir/sub/k.txt").await["id"].clone();

    let cursor = start(&client, &alice).await;
    delete(&client, &alice, "d.txt", false).await;
    delete(&client, &alice, "dir", true).await;
    let v = since(&client, &alice, &cursor).await;
    let gone: Vec<_> = items(&v).iter().filter(|i| i["deleted"] == true).collect();
    assert_eq!(gone.len(), 2, "{v}");
    assert!(gone.iter().any(|i| i["id"] == d));
    assert!(gone.iter().any(|i| i["id"] == dir));
    // Only the folder itself: what was inside goes with it.
    assert!(!items(&v).iter().any(|i| i["id"] == k), "{v}");
    assert!(gone.iter().all(|i| i.get("entry").is_none()));

    let cursor = v["cursor"].as_str().unwrap().to_string();
    let (s, trash) = call(&client, &alice, "GET", "/api/v1/library/trash", None).await;
    assert_eq!(s, Status::Ok, "{trash}");
    let trash_id = trash[0]["id"].as_str().unwrap().to_string();
    let (s, r) = call(
        &client,
        &alice,
        "POST",
        &format!("/api/v1/library/trash/{trash_id}/restore"),
        None,
    )
    .await;
    assert_eq!(s, Status::Ok, "{r}");
    let v = since(&client, &alice, &cursor).await;
    let back = one(&v, "d.txt");
    assert_eq!(back["deleted"], false);
    assert_eq!(back["id"], d, "a restored entry keeps its ID");
    assert_eq!(r["entry_id"], d);
}

#[tokio::test]
async fn pages_and_cursor_errors() {
    let tmp = tempfile::tempdir().unwrap();
    let client = test_client(&tmp).await;
    let alice = ready(&client, "alice").await;

    let mut cursor = start(&client, &alice).await;
    for name in ["p1.txt", "p2.txt", "p3.txt"] {
        put(&client, &alice, name, name).await;
    }
    let mut seen = Vec::new();
    loop {
        let v = feed(&client, &alice, &format!("cursor={cursor}&limit=1")).await;
        assert!(items(&v).len() <= 1, "{v}");
        for i in items(&v) {
            seen.push(i["entry"]["name"].as_str().unwrap().to_string());
        }
        cursor = v["cursor"].as_str().unwrap().to_string();
        if v["has_more"] == false {
            break;
        }
    }
    assert_eq!(seen, ["p1.txt", "p2.txt", "p3.txt"]);

    for bad in ["nope", "c1.12", "c9.1.ab"] {
        let (s, v) = call(
            &client,
            &alice,
            "GET",
            &format!("/api/v1/changes?cursor={bad}"),
            None,
        )
        .await;
        assert_eq!(s, Status::BadRequest, "{bad}: {v}");
        assert_eq!(v["error"]["code"], "invalid_request");
    }
    // Well-formed, but no such row (or another row's token): start over.
    let (seq, _) = cursor.trim_start_matches("c1.").split_once('.').unwrap();
    for stale in [
        "c1.99999999.0123456789abcdef".to_string(),
        format!("c1.{seq}.0000000000000000"),
    ] {
        let (s, v) = call(
            &client,
            &alice,
            "GET",
            &format!("/api/v1/changes?cursor={stale}"),
            None,
        )
        .await;
        assert_eq!(s, Status::Gone, "{stale}: {v}");
        assert_eq!(v["error"]["code"], "cursor_expired");
    }

    let (s, _) = call(&client, &alice, "GET", "/api/v1/changes", None).await;
    assert_eq!(s, Status::Ok);
    let (s, _) = call(&client, "not-a-token", "GET", "/api/v1/changes", None).await;
    assert_eq!(s, Status::Unauthorized);
}

#[tokio::test]
async fn old_rows_are_pruned_and_their_cursors_expire() {
    let tmp = tempfile::tempdir().unwrap();
    let client = test_client(&tmp).await;
    let alice = ready(&client, "alice").await;
    let old = start(&client, &alice).await;
    put(&client, &alice, "a.txt", "a").await;
    put(&client, &alice, "b.txt", "b").await;

    let pool = client.rocket().state::<DbPool>().unwrap();
    sqlx::query("UPDATE changes SET created_at = '2000-01-01T00:00:00Z'")
        .execute(pool)
        .await
        .unwrap();
    let removed = changes::prune(pool, changes::RETENTION_DAYS).await.unwrap();
    assert!(removed >= 2, "{removed}");
    let (left,): (i64,) = sqlx::query_as("SELECT COUNT(*) FROM changes")
        .fetch_one(pool)
        .await
        .unwrap();
    assert_eq!(left, 1, "the newest row stays");

    let (s, v) = call(
        &client,
        &alice,
        "GET",
        &format!("/api/v1/changes?cursor={old}"),
        None,
    )
    .await;
    assert_eq!(s, Status::Gone, "{v}");
    assert_eq!(v["error"]["code"], "cursor_expired");

    // A fresh start works, also right after pruning.
    let fresh = start(&client, &alice).await;
    put(&client, &alice, "c.txt", "c").await;
    one(&since(&client, &alice, &fresh).await, "c.txt");
}

async fn space(client: &Client, token: &str, body: Value) -> String {
    let (s, v) = call(client, token, "POST", "/api/v1/spaces", Some(body)).await;
    assert_eq!(s, Status::Ok, "{v}");
    v["id"].as_str().unwrap().to_string()
}

async fn grant(client: &Client, owner: &str, space: &str, username: &str) {
    let (s, v) = call(
        client,
        owner,
        "POST",
        &format!("/api/v1/spaces/{space}/access/user"),
        Some(json!({ "username": username, "permission": "read" })),
    )
    .await;
    assert_eq!(s, Status::Ok, "{v}");
}

async fn put_in_space(client: &Client, token: &str, space: &str, path: &str, body: &str) {
    let (s, v) = raw(
        client,
        token,
        "POST",
        &format!("/api/v1/spaces/{space}/files/upload?path={path}"),
        body,
    )
    .await;
    assert_eq!(s, Status::Ok, "{v}");
}

#[tokio::test]
async fn spaces_come_and_go() {
    let tmp = tempfile::tempdir().unwrap();
    let client = test_client(&tmp).await;
    let alice = ready(&client, "alice").await;
    let bob = ready(&client, "bob").await;
    let carol = ready(&client, "carol").await;
    let bob_cursor = start(&client, &bob).await;
    let carol_cursor = start(&client, &carol).await;

    let team = space(&client, &alice, json!({ "name": "Team files" })).await;
    put_in_space(&client, &alice, &team, "plan.txt", "plan").await;
    let v = since(&client, &bob, &bob_cursor).await;
    assert_eq!(items(&v).len(), 0, "no access yet: {v}");

    grant(&client, &alice, &team, "bob").await;
    let v = since(&client, &bob, v["cursor"].as_str().unwrap()).await;
    assert_eq!(
        items(&v).as_slice(),
        [json!({ "type": "space_added", "space_id": team, "name": "Team files" })],
        "{v}"
    );

    let cursor = v["cursor"].as_str().unwrap().to_string();
    put_in_space(&client, &alice, &team, "notes.txt", "notes").await;
    let v = since(&client, &bob, &cursor).await;
    let notes = one(&v, "notes.txt");
    assert_eq!(notes["target_type"], "space");
    assert_eq!(notes["target_id"], team);
    assert_eq!(notes["entry"]["parent_id"], team);

    let (s, r) = call(
        &client,
        &alice,
        "DELETE",
        &format!("/api/v1/spaces/{team}"),
        None,
    )
    .await;
    assert_eq!(s, Status::Ok, "{r}");
    let v = since(&client, &bob, v["cursor"].as_str().unwrap()).await;
    assert_eq!(
        items(&v).as_slice(),
        [json!({ "type": "space_removed", "space_id": team })],
        "{v}"
    );

    // Someone without access never hears about the space or its files.
    let v = since(&client, &carol, &carol_cursor).await;
    assert_eq!(items(&v).len(), 0, "{v}");
}

#[tokio::test]
async fn locked_spaces_say_what_changed_but_not_what_it_is() {
    let tmp = tempfile::tempdir().unwrap();
    let client = test_client(&tmp).await;
    let alice = ready(&client, "alice").await;
    let bob = ready(&client, "bob").await;
    let vault = space(
        &client,
        &alice,
        json!({ "name": "Vault", "password": "vault password 123" }),
    )
    .await;
    grant(&client, &alice, &vault, "bob").await;
    let cursor = start(&client, &bob).await;

    put_in_space(&client, &alice, &vault, "secret-name.txt", "s").await;
    let v = since(&client, &bob, &cursor).await;
    let locked: Vec<_> = items(&v).iter().filter(|i| i["locked"] == true).collect();
    assert_eq!(locked.len(), 1, "{v}");
    assert_eq!(locked[0]["target_id"], vault);
    assert_eq!(locked[0]["deleted"], false);
    assert!(locked[0].get("entry").is_none());
    assert!(!v.to_string().contains("secret-name"), "{v}");

    // The creator has it open and sees the entry.
    let v = feed(&client, &alice, &format!("cursor={cursor}")).await;
    one(&v, "secret-name.txt");
}

#[tokio::test]
async fn waiting_returns_as_soon_as_something_changes() {
    let tmp = tempfile::tempdir().unwrap();
    let client = test_client(&tmp).await;
    let alice = ready(&client, "alice").await;
    let cursor = start(&client, &alice).await;

    // Nothing changes: back after about the wait, with no items.
    let t = Instant::now();
    let v = feed(&client, &alice, &format!("cursor={cursor}&wait=1")).await;
    assert!(
        t.elapsed() >= Duration::from_millis(900),
        "{:?}",
        t.elapsed()
    );
    assert_eq!(items(&v).len(), 0);

    let t = Instant::now();
    let query = format!("cursor={cursor}&wait=20");
    let (v, _) = tokio::join!(feed(&client, &alice, &query), async {
        tokio::time::sleep(Duration::from_millis(300)).await;
        put(&client, &alice, "late.txt", "late").await
    });
    one(&v, "late.txt");
    assert!(t.elapsed() < Duration::from_secs(15), "{:?}", t.elapsed());
}
