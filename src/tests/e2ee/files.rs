//! E2EE files end to end: a library, folders and files, downloads with
//! ranges, the change feed, the path routes and "Secure my account".

use irondrive_crypto::format::chain::{ChainKind, ChainRecord};
use irondrive_crypto::wrap::unwrap;
use irondrive_crypto::Id;
use rocket::http::{Method, Status};
use rocket::serde::json::serde_json::{json, Value};

use super::client::unb;
use super::devices::rotation;
use super::drive::{
    call, child_of, create_library, data, download, folder, get_json, get_raw, name_json,
    upload_new, Lib,
};
use super::{code, e2ee_user, server, server_with, user, Setup};

fn small_chunks() -> Setup {
    Setup {
        chunk_size_bytes: 65_536,
        ..Setup::default()
    }
}

#[tokio::test]
async fn a_file_goes_up_in_chunks_and_comes_back() {
    let tmp = tempfile::tempdir().unwrap();
    let client = server_with(&tmp, true, small_chunks()).await;
    let (alice, _) = e2ee_user(&client, "alice").await;
    let (s, v) = get_json(&client, &alice.token, "/api/v1/e2ee/library").await;
    assert_eq!((s, code(&v)), (Status::NotFound, "e2ee_no_library"));

    let lib = create_library(&client, &alice).await;
    let (s, v) = get_json(&client, &alice.token, "/api/v1/e2ee/library").await;
    assert_eq!(s, Status::Ok);
    assert_eq!(v["id"], lib.id.to_hyphenated());
    assert_eq!(v["epoch"], 1);
    assert_eq!(v["root_keys"].as_array().unwrap().len(), 1);
    // One library per account.
    let again = create_library_raw(&client, &alice).await;
    assert_eq!(again, Status::Conflict);

    let docs = folder(&client, &alice, &lib.root, "Docs").await;
    let content = data(200_000, 1);
    let (file, committed) = upload_new(&client, &alice, &lib, &docs, "report.pdf", &content).await;
    let entry = &committed["entry"];
    assert_eq!(entry["id"], file.hyph());
    assert!(entry["name"].is_null(), "the server never has a name");
    assert!(entry["enc_name"].is_string());
    assert_eq!(entry["kind"], "file");
    assert_eq!(entry["etag"], committed["version"]["id"]);
    assert_eq!(committed["version"]["current"], true);

    let (s, v) = get_json(
        &client,
        &alice.token,
        &format!("/api/v1/e2ee/entries/{}/children", lib.id.to_hyphenated()),
    )
    .await;
    assert_eq!(s, Status::Ok);
    assert_eq!(v["entries"].as_array().unwrap().len(), 1);
    assert_eq!(v["entries"][0]["kind"], "folder");
    let (_, v) = get_json(
        &client,
        &alice.token,
        &format!("/api/v1/e2ee/entries/{}/children", docs.hyph()),
    )
    .await;
    assert_eq!(v["entries"][0]["id"], file.hyph());

    let version = &committed["version"];
    assert_eq!(download(&client, &alice, &lib, version).await, content);

    // Ranges come straight from the blob.
    let id = version["id"].as_str().unwrap();
    let url = format!("/api/v1/e2ee/versions/{id}/blob");
    let whole = get_raw(&client, &alice.token, &url, None).await.bytes;
    let part = get_raw(&client, &alice.token, &url, Some("bytes=100-199")).await;
    assert_eq!(part.status, Status::PartialContent);
    assert_eq!(part.bytes, whole[100..200]);
    assert_eq!(
        part.content_range.unwrap(),
        format!("bytes 100-199/{}", whole.len())
    );
    let beyond = format!("bytes={}-", whole.len() + 10);
    let none = get_raw(&client, &alice.token, &url, Some(&beyond)).await;
    assert_eq!(none.status, Status::RangeNotSatisfiable);

    // Another user can't see any of it.
    let bob = user(&client, "bob").await;
    let (s, _) = get_json(&client, &bob.token, &url).await;
    assert_eq!(s, Status::NotFound);
    let entry_url = format!("/api/v1/e2ee/entries/{}", file.hyph());
    let (s, _) = get_json(&client, &bob.token, &entry_url).await;
    assert_eq!(s, Status::NotFound);
}

async fn create_library_raw(
    client: &rocket::local::asynchronous::Client,
    account: &super::Account,
) -> Status {
    let id = Id::from_bytes(*uuid::Uuid::new_v4().as_bytes());
    let root = irondrive_crypto::Key::generate().unwrap();
    let rec = super::drive::record(
        ChainKind::NodeKey,
        (&root, id, 1),
        (&account.ark, account.uid, account.ark_version),
    );
    call(
        client,
        &account.token,
        Method::Post,
        "/api/v1/e2ee/library",
        Some(json!({ "id": id.to_hyphenated(), "root_key": super::client::b(&rec.to_bytes()) })),
        &[],
    )
    .await
    .0
}

#[tokio::test]
async fn the_root_key_must_name_the_account_and_its_current_ark() {
    let tmp = tempfile::tempdir().unwrap();
    let client = server(&tmp, true).await;
    let (alice, _) = e2ee_user(&client, "alice").await;
    let id = super::client::new_id();
    let root = irondrive_crypto::Key::generate().unwrap();
    for (parent, version, want) in [
        (super::client::new_id(), 1, "malformed"),
        (alice.uid, 2, "conflict"),
    ] {
        let rec = super::drive::record(
            ChainKind::NodeKey,
            (&root, id, 1),
            (&alice.ark, parent, version),
        );
        let (s, v) = call(
            &client,
            &alice.token,
            Method::Post,
            "/api/v1/e2ee/library",
            Some(
                json!({ "id": id.to_hyphenated(), "root_key": super::client::b(&rec.to_bytes()) }),
            ),
            &[],
        )
        .await;
        assert_eq!(code(&v), want, "{s} {v}");
    }
}

#[tokio::test]
async fn path_routes_answer_e2ee_space() {
    let tmp = tempfile::tempdir().unwrap();
    let client = server(&tmp, true).await;
    let (alice, _) = e2ee_user(&client, "alice").await;
    let lib = create_library(&client, &alice).await;
    let (file, _) = upload_new(&client, &alice, &lib, &lib.root, "a.txt", b"hello").await;
    for url in [
        format!("/api/v1/files/{}", file.hyph()),
        format!("/api/v1/files/{}/download", file.hyph()),
        format!("/api/v1/files/{}/list", lib.id.to_hyphenated()),
    ] {
        let (s, v) = get_json(&client, &alice.token, &url).await;
        assert_eq!((s, code(&v)), (Status::Conflict, "e2ee_space"), "{url}");
    }
    // Someone else's IDs stay unknown.
    let bob = user(&client, "bob").await;
    let (s, _) = get_json(
        &client,
        &bob.token,
        &format!("/api/v1/files/{}", file.hyph()),
    )
    .await;
    assert_eq!(s, Status::NotFound);
}

#[tokio::test]
async fn nothing_answers_with_e2ee_off() {
    let tmp = tempfile::tempdir().unwrap();
    let client = server(&tmp, false).await;
    let alice = user(&client, "alice").await;
    for url in [
        "/api/v1/e2ee/library",
        "/api/v1/e2ee/trash",
        "/api/v1/e2ee/uploads/x",
    ] {
        let (s, _) = get_json(&client, &alice.token, url).await;
        assert_eq!(s, Status::NotFound, "{url}");
    }
}

/// Items of a feed page for the E2EE library.
fn e2ee_items(page: &Value) -> Vec<Value> {
    page["items"]
        .as_array()
        .unwrap()
        .iter()
        .filter(|i| i["target_type"] == "e2ee_library" || i["type"] == "keys")
        .cloned()
        .collect()
}

#[tokio::test]
async fn the_change_feed_carries_encrypted_entries_and_key_changes() {
    let tmp = tempfile::tempdir().unwrap();
    let client = server(&tmp, true).await;
    let (alice, _) = e2ee_user(&client, "alice").await;
    let (_, start) = get_json(&client, &alice.token, "/api/v1/changes").await;
    let cursor = start["cursor"].as_str().unwrap().to_string();

    let lib = create_library(&client, &alice).await;
    let docs = folder(&client, &alice, &lib.root, "Docs").await;
    let (file, _) = upload_new(&client, &alice, &lib, &docs, "a.txt", b"one").await;

    let (s, page) = get_json(
        &client,
        &alice.token,
        &format!("/api/v1/changes?cursor={cursor}"),
    )
    .await;
    assert_eq!(s, Status::Ok, "{page}");
    let items = e2ee_items(&page);
    assert!(items
        .iter()
        .any(|i| i["type"] == "keys" && i["scope"] == "library"));
    assert!(items
        .iter()
        .any(|i| i["type"] == "keys" && i["scope"] == "account"));
    let entries: Vec<&Value> = items.iter().filter(|i| i["type"] == "entry").collect();
    assert_eq!(entries.len(), 2, "{items:?}");
    for e in &entries {
        assert_eq!(e["deleted"], false);
        assert!(e["entry"]["name"].is_null());
        assert!(e["entry"]["enc_name"].is_string());
        assert!(e["entry"].get("path").is_none());
    }
    let cursor = page["cursor"].as_str().unwrap().to_string();

    // Moving the folder to the trash: it's deleted, and so is the file
    // below it the next time it changes; restoring brings both back.
    let (s, v) = call(
        &client,
        &alice.token,
        Method::Delete,
        &format!("/api/v1/e2ee/entries/{}", docs.hyph()),
        None,
        &[(
            "If-Match",
            etag_of(&client, &alice.token, &docs.hyph()).await,
        )],
    )
    .await;
    assert_eq!(s, Status::Ok, "{v}");
    let (_, page) = get_json(
        &client,
        &alice.token,
        &format!("/api/v1/changes?cursor={cursor}"),
    )
    .await;
    let items = e2ee_items(&page);
    assert_eq!(items.len(), 1, "{items:?}");
    assert_eq!(items[0]["id"], docs.hyph());
    assert_eq!(items[0]["deleted"], true);
    let cursor = page["cursor"].as_str().unwrap().to_string();

    let (s, v) = call(
        &client,
        &alice.token,
        Method::Post,
        &format!("/api/v1/e2ee/entries/{}/restore", docs.hyph()),
        None,
        &[],
    )
    .await;
    assert_eq!(s, Status::Ok, "{v}");
    let (_, page) = get_json(
        &client,
        &alice.token,
        &format!("/api/v1/changes?cursor={cursor}"),
    )
    .await;
    let ids: Vec<String> = e2ee_items(&page)
        .iter()
        .filter(|i| i["deleted"] == false)
        .map(|i| i["id"].as_str().unwrap().to_string())
        .collect();
    assert!(
        ids.contains(&docs.hyph()) && ids.contains(&file.hyph()),
        "{ids:?}"
    );
}

/// The entry's current etag, for `If-Match`.
pub async fn etag_of(
    client: &rocket::local::asynchronous::Client,
    token: &str,
    id: &str,
) -> String {
    let (s, v) = get_json(client, token, &format!("/api/v1/e2ee/entries/{id}")).await;
    assert_eq!(s, Status::Ok, "{v}");
    format!("\"{}\"", v["etag"].as_str().unwrap())
}

#[tokio::test]
async fn securing_the_account_wraps_the_library_root_again() {
    let tmp = tempfile::tempdir().unwrap();
    let client = server(&tmp, true).await;
    let (mut alice, _) = e2ee_user(&client, "alice").await;
    let lib: Lib = create_library(&client, &alice).await;
    let (_, committed) = upload_new(&client, &alice, &lib, &lib.root, "a.txt", b"before").await;
    let url = "/api/v1/e2ee/account/rotate";

    let mut body = rotation(&mut alice, &[], None);
    // Without the library's root key the rotation would strand it.
    let (s, v) = call(
        &client,
        &alice.token,
        Method::Post,
        url,
        Some(body.clone()),
        &[],
    )
    .await;
    assert_eq!(
        (s, code(&v)),
        (Status::UnprocessableEntity, "malformed"),
        "{v}"
    );
    let rec = super::drive::record(
        ChainKind::NodeKey,
        (&lib.root.key, lib.id, 1),
        (&alice.ark, alice.uid, 2),
    );
    body["library_keys"] = json!([super::client::b(&rec.to_bytes())]);
    let (s, v) = call(&client, &alice.token, Method::Post, url, Some(body), &[]).await;
    assert_eq!(s, Status::Ok, "{v}");

    // The stored root key opens with the new ARK, and the file with it.
    let (_, lib_json) = get_json(&client, &alice.token, "/api/v1/e2ee/library").await;
    let stored = ChainRecord::parse(&unb(&lib_json["root_keys"][0]["record"])).unwrap();
    assert_eq!(lib_json["root_keys"][0]["ark_version"], 2);
    let root = unwrap(&alice.ark, &stored.wrap, &stored.context()).unwrap();
    assert_eq!(root, lib.root.key);
    let opened = download(&client, &alice, &lib, &committed["version"]).await;
    assert_eq!(opened, b"before");
}

#[tokio::test]
async fn names_are_unique_in_a_folder_and_moves_need_a_new_key() {
    let tmp = tempfile::tempdir().unwrap();
    let client = server(&tmp, true).await;
    let (alice, _) = e2ee_user(&client, "alice").await;
    let lib = create_library(&client, &alice).await;
    let a = folder(&client, &alice, &lib.root, "A").await;
    let b = folder(&client, &alice, &lib.root, "B").await;
    let (file, _) = upload_new(&client, &alice, &lib, &a, "x.txt", b"x").await;

    // A second "A" at the top is refused, with the one that has the name.
    let dup = child_of(&lib.root, super::client::new_id());
    let mut body = name_json(&lib.root, dup.id, "A");
    body["id"] = json!(dup.hyph());
    body["key"] = json!(super::client::b(&dup.chain[0].to_bytes()));
    let url = format!("/api/v1/e2ee/entries/{}/folders", lib.id.to_hyphenated());
    let (s, v) = call(&client, &alice.token, Method::Post, &url, Some(body), &[]).await;
    assert_eq!((s, code(&v)), (Status::Conflict, "name_taken"));
    assert_eq!(v["error"]["details"]["existing_id"], a.hyph());

    // Move x.txt from A to B: If-Match is required, and a new key version
    // under B.
    let entry_url = format!("/api/v1/e2ee/entries/{}", file.hyph());
    let moved = file.rekeyed(&b);
    let mut body = name_json(&b, file.id, "x.txt");
    body["parent_id"] = json!(b.hyph());
    let (s, v) = call(
        &client,
        &alice.token,
        Method::Patch,
        &entry_url,
        Some(body.clone()),
        &[],
    )
    .await;
    assert_eq!(
        (s, code(&v)),
        (Status::PreconditionRequired, "precondition_required")
    );
    let tag = etag_of(&client, &alice.token, &file.hyph()).await;
    let (s, v) = call(
        &client,
        &alice.token,
        Method::Patch,
        &entry_url,
        Some(body.clone()),
        &[("If-Match", tag.clone())],
    )
    .await;
    assert_eq!(
        (s, code(&v)),
        (Status::UnprocessableEntity, "malformed"),
        "a move without a key"
    );
    body["key"] = json!(super::client::b(&moved.chain[0].to_bytes()));
    let (s, v) = call(
        &client,
        &alice.token,
        Method::Patch,
        &entry_url,
        Some(body.clone()),
        &[("If-Match", "\"nope\"".into())],
    )
    .await;
    assert_eq!(s, Status::PreconditionFailed, "{v}");
    let (s, v) = call(
        &client,
        &alice.token,
        Method::Patch,
        &entry_url,
        Some(body),
        &[("If-Match", tag)],
    )
    .await;
    assert_eq!(s, Status::Ok, "{v}");
    assert_eq!(v["parent_id"], b.hyph());
    assert_eq!(v["keys"].as_array().unwrap().len(), 2);

    // A folder can't go inside itself.
    let inner = folder(&client, &alice, &a, "inner").await;
    let mut body = name_json(&inner, a.id, "A");
    body["parent_id"] = json!(inner.hyph());
    body["key"] = json!(super::client::b(&a.rekeyed(&inner).chain[0].to_bytes()));
    let tag = etag_of(&client, &alice.token, &a.hyph()).await;
    let (s, v) = call(
        &client,
        &alice.token,
        Method::Patch,
        &format!("/api/v1/e2ee/entries/{}", a.hyph()),
        Some(body),
        &[("If-Match", tag)],
    )
    .await;
    assert_eq!(
        (s, code(&v)),
        (Status::UnprocessableEntity, "validation"),
        "{v}"
    );
}
