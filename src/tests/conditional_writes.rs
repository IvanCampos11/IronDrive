//! `If-Match` / `If-None-Match` on uploads, renames, moves and deletes (#99).
//! A conflicting upload never replaces the file; it is kept as a copy.

use rocket::http::{ContentType, Header, Status};
use rocket::local::asynchronous::Client;
use rocket::serde::json::serde_json::{self, json, Value};

use super::id_routes::{call, password};
use super::library_fs::{auth_header, create_ready_user, test_client};
use super::page_routes::page_test_client;

/// Send a request with optional `If-Match` / `If-None-Match` and a raw or
/// JSON body.
async fn send(
    client: &Client,
    token: &str,
    method: &str,
    url: &str,
    conditions: &[(&'static str, String)],
    body: Option<String>,
) -> (Status, Value) {
    let mut req = match method {
        "DELETE" => client.delete(url.to_string()),
        "PUT" => client.put(url.to_string()),
        _ => client.post(url.to_string()),
    }
    .header(auth_header(token));
    for (name, value) in conditions {
        req = req.header(Header::new(*name, value.clone()));
    }
    if let Some(b) = body {
        if b.starts_with('{') {
            req = req.header(ContentType::JSON);
        }
        req = req.body(b);
    }
    let r = req.dispatch().await;
    let status = r.status();
    let text = r.into_string().await.unwrap_or_default();
    (status, serde_json::from_str(&text).unwrap_or(Value::Null))
}

fn if_match(etag: &str) -> Vec<(&'static str, String)> {
    vec![("If-Match", format!("\"{etag}\""))]
}

async fn upload(
    client: &Client,
    token: &str,
    path: &str,
    body: &str,
    conditions: &[(&'static str, String)],
) -> (Status, Value) {
    send(
        client,
        token,
        "POST",
        &format!("/api/v1/library/upload?path={path}"),
        conditions,
        Some(body.to_string()),
    )
    .await
}

/// Percent-encode a path for a query string.
fn enc(path: &str) -> String {
    path.bytes()
        .map(|b| {
            if b.is_ascii_alphanumeric() || b"/-_.~".contains(&b) {
                (b as char).to_string()
            } else {
                format!("%{b:02X}")
            }
        })
        .collect()
}

async fn read(client: &Client, token: &str, path: &str) -> String {
    let r = client
        .get(format!("/api/v1/library/download?path={}", enc(path)))
        .header(auth_header(token))
        .dispatch()
        .await;
    assert_eq!(r.status(), Status::Ok, "{path}");
    r.into_string().await.unwrap()
}

async fn names(client: &Client, token: &str, dir: &str) -> Vec<String> {
    let (_, v) = call(
        client,
        token,
        "GET",
        &format!("/api/v1/library/list?path={dir}"),
        None,
    )
    .await;
    v["entries"]
        .as_array()
        .unwrap()
        .iter()
        .map(|e| e["name"].as_str().unwrap().to_string())
        .collect()
}

async fn etag_of(client: &Client, token: &str, path: &str) -> String {
    let (_, v) = call(
        client,
        token,
        "GET",
        &format!("/api/v1/library/info?path={path}"),
        None,
    )
    .await;
    v["etag"].as_str().unwrap().to_string()
}

#[tokio::test]
async fn upload_with_if_match() {
    let tmp = tempfile::tempdir().unwrap();
    let client = test_client(&tmp).await;
    let alice = create_ready_user(&client, "alice", "alice@example.com", &password()).await;
    let (_, first) = upload(&client, &alice, "a.txt", "one", &[]).await;
    let base = first["etag"]
        .as_str()
        .expect("upload returns etag")
        .to_string();
    assert_eq!(base, etag_of(&client, &alice, "a.txt").await);

    // Matching etag: written, and the response has the next etag.
    let (status, second) = upload(&client, &alice, "a.txt", "two", &if_match(&base)).await;
    assert_eq!(status, Status::Ok, "{second}");
    let next = second["etag"].as_str().unwrap().to_string();
    assert_ne!(next, base);
    assert_eq!(read(&client, &alice, "a.txt").await, "two");

    // Stale etag (another device wrote meanwhile): 412, the file is left
    // alone and the upload is kept as a conflict copy.
    let (status, err) = upload(&client, &alice, "a.txt", "three", &if_match(&base)).await;
    assert_eq!(status, Status::PreconditionFailed, "{err}");
    let details = &err["error"]["details"];
    assert_eq!(err["error"]["code"], "precondition_failed");
    assert_eq!(details["current_etag"], next.as_str());
    assert!(details["current_id"].is_string());
    let copy = details["conflict_copy"]["path"]
        .as_str()
        .unwrap()
        .to_string();
    assert!(
        copy.starts_with("a (conflict ") && copy.ends_with(").txt"),
        "{copy}"
    );
    assert!(details["conflict_copy"]["id"].is_string());
    assert!(details["conflict_copy"]["etag"].is_string());
    assert_eq!(read(&client, &alice, "a.txt").await, "two");
    assert_eq!(read(&client, &alice, &copy).await, "three");

    // A second conflict in the same minute gets its own name.
    let (status, err) = upload(&client, &alice, "a.txt", "four", &if_match(&base)).await;
    assert_eq!(status, Status::PreconditionFailed);
    let copy2 = err["error"]["details"]["conflict_copy"]["path"]
        .as_str()
        .unwrap()
        .to_string();
    assert_ne!(copy2, copy);
    assert_eq!(read(&client, &alice, &copy2).await, "four");

    // Unquoted, weak and listed etags are accepted too.
    let forms: [fn(&str) -> String; 3] = [
        |e| e.to_string(),
        |e| format!("W/\"{e}\""),
        |e| format!("\"other\", \"{e}\""),
    ];
    for form in forms {
        let current = etag_of(&client, &alice, "a.txt").await;
        let (status, v) = upload(
            &client,
            &alice,
            "a.txt",
            "five",
            &[("If-Match", form(&current))],
        )
        .await;
        assert_eq!(status, Status::Ok, "{v}");
    }
}

#[tokio::test]
async fn if_none_match_star_creates_only() {
    let tmp = tempfile::tempdir().unwrap();
    let client = test_client(&tmp).await;
    let alice = create_ready_user(&client, "alice", "alice@example.com", &password()).await;
    let create = vec![("If-None-Match", "*".to_string())];

    let (status, _) = upload(&client, &alice, "new.txt", "mine", &create).await;
    assert_eq!(status, Status::Ok);
    // Someone else created it first: theirs stays, ours is the copy.
    let (status, err) = upload(&client, &alice, "new.txt", "second", &create).await;
    assert_eq!(status, Status::PreconditionFailed);
    let copy = err["error"]["details"]["conflict_copy"]["path"]
        .as_str()
        .unwrap()
        .to_string();
    assert_eq!(read(&client, &alice, "new.txt").await, "mine");
    assert_eq!(read(&client, &alice, &copy).await, "second");

    // `If-Match: *` needs something to be there.
    let any = vec![("If-Match", "*".to_string())];
    let (status, err) = upload(&client, &alice, "missing.txt", "x", &any).await;
    assert_eq!(status, Status::PreconditionFailed);
    assert!(err["error"]["details"]["current_etag"].is_null());
    let (status, _) = upload(&client, &alice, "new.txt", "replaced", &any).await;
    assert_eq!(status, Status::Ok);
}

#[tokio::test]
async fn edit_of_a_deleted_file_is_kept() {
    let tmp = tempfile::tempdir().unwrap();
    let client = test_client(&tmp).await;
    let alice = create_ready_user(&client, "alice", "alice@example.com", &password()).await;
    let (_, v) = upload(&client, &alice, "gone.txt", "old", &[]).await;
    let base = v["etag"].as_str().unwrap().to_string();
    let (status, _) = send(
        &client,
        &alice,
        "DELETE",
        "/api/v1/library/delete?path=gone.txt",
        &[],
        None,
    )
    .await;
    assert_eq!(status, Status::Ok);

    let (status, err) = upload(&client, &alice, "gone.txt", "edited", &if_match(&base)).await;
    assert_eq!(status, Status::PreconditionFailed);
    let copy = err["error"]["details"]["conflict_copy"]["path"]
        .as_str()
        .unwrap()
        .to_string();
    assert_eq!(read(&client, &alice, &copy).await, "edited");
}

#[tokio::test]
async fn renames_moves_and_deletes_check_the_etag() {
    let tmp = tempfile::tempdir().unwrap();
    let client = test_client(&tmp).await;
    let alice = create_ready_user(&client, "alice", "alice@example.com", &password()).await;
    upload(&client, &alice, "docs/a.txt", "a", &[]).await;
    let file = etag_of(&client, &alice, "docs/a.txt").await;
    let folder = etag_of(&client, &alice, "docs").await;

    // Changed meanwhile: the rename is refused and nothing moves.
    upload(&client, &alice, "docs/a.txt", "a2", &[]).await;
    let rename = |to: &str| json!({ "old_path": "docs/a.txt", "new_path": to }).to_string();
    let (status, err) = send(
        &client,
        &alice,
        "POST",
        "/api/v1/library/rename",
        &if_match(&file),
        Some(rename("docs/b.txt")),
    )
    .await;
    assert_eq!(status, Status::PreconditionFailed);
    assert!(err["error"]["details"].get("conflict_copy").is_none());
    assert_eq!(names(&client, &alice, "docs").await, vec!["a.txt"]);

    let fresh = etag_of(&client, &alice, "docs/a.txt").await;
    let (status, v) = send(
        &client,
        &alice,
        "POST",
        "/api/v1/library/rename",
        &if_match(&fresh),
        Some(rename("docs/b.txt")),
    )
    .await;
    assert_eq!(status, Status::Ok, "{v}");
    assert_eq!(v["etag"], etag_of(&client, &alice, "docs/b.txt").await);

    // A folder whose contents changed since it was seen isn't deleted.
    let (status, _) = send(
        &client,
        &alice,
        "DELETE",
        "/api/v1/library/delete?path=docs",
        &if_match(&folder),
        None,
    )
    .await;
    assert_eq!(status, Status::PreconditionFailed);
    assert_eq!(names(&client, &alice, "docs").await, vec!["b.txt"]);
    let fresh = etag_of(&client, &alice, "docs").await;
    let (status, _) = send(
        &client,
        &alice,
        "DELETE",
        "/api/v1/library/delete?path=docs&permanent=true",
        &if_match(&fresh),
        None,
    )
    .await;
    assert_eq!(status, Status::Ok);
}

#[tokio::test]
async fn id_routes_take_conditions() {
    let tmp = tempfile::tempdir().unwrap();
    let client = test_client(&tmp).await;
    let alice = create_ready_user(&client, "alice", "alice@example.com", &password()).await;
    let (_, v) = upload(&client, &alice, "a.txt", "one", &[]).await;
    let id = v["id"].as_str().unwrap().to_string();
    let base = v["etag"].as_str().unwrap().to_string();
    upload(&client, &alice, "a.txt", "two", &[]).await;

    let (status, err) = send(
        &client,
        &alice,
        "PUT",
        &format!("/api/v1/files/{id}/content"),
        &if_match(&base),
        Some("from another device".into()),
    )
    .await;
    assert_eq!(status, Status::PreconditionFailed);
    let copy_id = err["error"]["details"]["conflict_copy"]["id"]
        .as_str()
        .unwrap()
        .to_string();
    let r = client
        .get(format!("/api/v1/files/{copy_id}/download"))
        .header(auth_header(&alice))
        .dispatch()
        .await;
    assert_eq!(r.into_string().await.unwrap(), "from another device");
    assert_eq!(read(&client, &alice, "a.txt").await, "two");

    // Rename by ID with a stale etag.
    let (status, _) = send(
        &client,
        &alice,
        "POST",
        &format!("/api/v1/files/{id}/rename"),
        &if_match(&base),
        Some(json!({ "name": "b.txt" }).to_string()),
    )
    .await;
    assert_eq!(status, Status::PreconditionFailed);

    // Delete by ID with a stale etag, then the current one.
    let (status, _) = send(
        &client,
        &alice,
        "DELETE",
        &format!("/api/v1/files/{id}"),
        &if_match(&base),
        None,
    )
    .await;
    assert_eq!(status, Status::PreconditionFailed);
    let current = etag_of(&client, &alice, "a.txt").await;
    let (status, _) = send(
        &client,
        &alice,
        "DELETE",
        &format!("/api/v1/files/{id}"),
        &if_match(&current),
        None,
    )
    .await;
    assert_eq!(status, Status::Ok);

    // New file in a folder by ID, only if the name is free.
    let (_, root) = call(&client, &alice, "GET", "/api/v1/library/list", None).await;
    let lib = root["entries"][0]["parent_id"]
        .as_str()
        .unwrap()
        .to_string();
    let url = format!("/api/v1/files/{lib}/upload?name=n.txt");
    let create = vec![("If-None-Match", "*".to_string())];
    let (status, _) = send(&client, &alice, "POST", &url, &create, Some("1".into())).await;
    assert_eq!(status, Status::Ok);
    let (status, _) = send(&client, &alice, "POST", &url, &create, Some("2".into())).await;
    assert_eq!(status, Status::PreconditionFailed);
    assert_eq!(read(&client, &alice, "n.txt").await, "1");
}

#[tokio::test]
async fn concurrent_conditional_uploads_never_both_win() {
    let tmp = tempfile::tempdir().unwrap();
    let client = test_client(&tmp).await;
    let alice = create_ready_user(&client, "alice", "alice@example.com", &password()).await;
    let (_, v) = upload(&client, &alice, "race.txt", "base", &[]).await;
    let base = v["etag"].as_str().unwrap().to_string();

    let cond = if_match(&base);
    let (a, b) = tokio::join!(
        upload(&client, &alice, "race.txt", "from a", &cond),
        upload(&client, &alice, "race.txt", "from b", &cond),
    );
    let mut statuses = [a.0.code, b.0.code];
    statuses.sort();
    assert_eq!(statuses, [200, 412], "{a:?} {b:?}");
    let (winner, loser) = if a.0 == Status::Ok { (a, b) } else { (b, a) };
    let _ = winner;
    let copy = loser.1["error"]["details"]["conflict_copy"]["path"]
        .as_str()
        .unwrap()
        .to_string();
    let kept = read(&client, &alice, "race.txt").await;
    let copied = read(&client, &alice, &copy).await;
    let mut both = [kept, copied];
    both.sort();
    assert_eq!(both, ["from a".to_string(), "from b".to_string()]);
}

#[tokio::test]
async fn chunked_upload_conflict_keeps_a_copy() {
    let tmp = tempfile::tempdir().unwrap();
    let client = page_test_client(&tmp).await;
    let alice = create_ready_user(&client, "alice", "alice@example.com", &password()).await;
    let (_, v) = upload(&client, &alice, "big.bin", "small first", &[]).await;
    let base = v["etag"].as_str().unwrap().to_string();
    upload(&client, &alice, "big.bin", "changed elsewhere", &[]).await;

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
    let payload = vec![3u8; chunk + 1];
    for (i, part) in payload.chunks(chunk).enumerate() {
        let r = client
            .put(format!("/api/v1/library/chunked/upload/{upload_id}/{i}"))
            .header(auth_header(&alice))
            .body(part)
            .dispatch()
            .await;
        assert_eq!(r.status(), Status::Ok);
    }
    let complete = json!({ "upload_id": upload_id }).to_string();
    let (status, err) = send(
        &client,
        &alice,
        "POST",
        "/api/v1/library/chunked/complete",
        &if_match(&base),
        Some(complete.clone()),
    )
    .await;
    assert_eq!(status, Status::PreconditionFailed, "{err}");
    let copy = err["error"]["details"]["conflict_copy"]["path"]
        .as_str()
        .unwrap()
        .to_string();
    assert_eq!(read(&client, &alice, "big.bin").await, "changed elsewhere");
    let (_, info) = call(
        &client,
        &alice,
        "GET",
        &format!("/api/v1/library/info?path={}", enc(&copy)),
        None,
    )
    .await;
    assert_eq!(info["size"], payload.len());

    // The session is used up.
    let (status, _) = send(
        &client,
        &alice,
        "POST",
        "/api/v1/library/chunked/complete",
        &[],
        Some(complete),
    )
    .await;
    assert_eq!(status, Status::NotFound);
}

#[tokio::test]
async fn space_routes_take_conditions() {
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
    let sid = space["id"].as_str().unwrap().to_string();
    let url = format!("/api/v1/spaces/{sid}/files/upload?path=s.txt");
    let (_, v) = send(&client, &alice, "POST", &url, &[], Some("one".into())).await;
    let base = v["etag"].as_str().unwrap().to_string();
    let (status, _) = send(&client, &alice, "POST", &url, &[], Some("two".into())).await;
    assert_eq!(status, Status::Ok);

    let (status, err) = send(
        &client,
        &alice,
        "POST",
        &url,
        &if_match(&base),
        Some("three".into()),
    )
    .await;
    assert_eq!(status, Status::PreconditionFailed);
    assert!(err["error"]["details"]["conflict_copy"]["path"].is_string());

    let (status, _) = send(
        &client,
        &alice,
        "DELETE",
        &format!("/api/v1/spaces/{sid}/files/delete?path=s.txt"),
        &if_match(&base),
        None,
    )
    .await;
    assert_eq!(status, Status::PreconditionFailed);
    let (status, _) = send(
        &client,
        &alice,
        "POST",
        &format!("/api/v1/spaces/{sid}/files/rename"),
        &if_match(&base),
        Some(json!({ "old_path": "s.txt", "new_path": "t.txt" }).to_string()),
    )
    .await;
    assert_eq!(status, Status::PreconditionFailed);
}
