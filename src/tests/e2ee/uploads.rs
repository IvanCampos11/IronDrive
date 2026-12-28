//! The checks on every E2EE commit (e2ee.md §5.5, §7.1): all of them made
//! by a server that has no keys.

use irondrive_crypto::format::chain::ChainKind;
use rocket::http::{Method, Status};
use rocket::local::asynchronous::Client;
use rocket::serde::json::serde_json::{json, Value};

use super::client::{b, new_id, Account};
use super::drive::{
    call, child_of, commit, create_library, data, download, encrypt_version, folder, get_json,
    new_file_json, put_chunk, record, send_all, sha, start_upload, upload_new, version_json, Blob,
    Lib, Node,
};
use super::files::etag_of;
use super::{code, e2ee_user, server, server_with, Setup};
use crate::db::DbPool;

async fn count(client: &Client, sql: &str) -> i64 {
    let pool = client.rocket().state::<DbPool>().unwrap();
    sqlx::query_scalar(sqlx::AssertSqlSafe(sql.to_string()))
        .fetch_one(pool)
        .await
        .unwrap()
}

/// Start an upload of `blob` and send all of it; returns the upload ID.
async fn staged(client: &Client, alice: &Account, lib: &Lib, blob: &Blob) -> String {
    let (s, up) = start_upload(client, alice, lib, blob, blob.bytes.len()).await;
    assert_eq!(s, Status::Ok, "{up}");
    send_all(client, &alice.token, &up, &blob.bytes).await;
    up["upload_id"].as_str().unwrap().to_string()
}

fn new_file_body(alice: &Account, parent: &Node, file: &Node, blob: &Blob, name: &str) -> Value {
    json!({
        "version": version_json(alice, blob, None),
        "entry": new_file_json(parent, file, name),
    })
}

#[tokio::test]
async fn the_digest_must_match_and_a_failed_commit_stores_nothing() {
    let tmp = tempfile::tempdir().unwrap();
    let client = server(&tmp, true).await;
    let (alice, _) = e2ee_user(&client, "alice").await;
    let lib = create_library(&client, &alice).await;
    let file = child_of(&lib.root, new_id());
    let blob = encrypt_version(&file, new_id(), &data(5000, 2));
    let id = staged(&client, &alice, &lib, &blob).await;
    let body = new_file_body(&alice, &lib.root, &file, &blob, "a.bin");

    let (s, v) = commit(
        &client,
        &alice.token,
        &id,
        body.clone(),
        "sha-256=:AAAA:",
        None,
    )
    .await;
    assert_eq!((s, code(&v)), (Status::BadRequest, "digest_required"));
    let wrong = format!("sha-256=:{}:", b(&sha(b"something else")));
    let (s, v) = commit(&client, &alice.token, &id, body.clone(), &wrong, None).await;
    assert_eq!(
        (s, code(&v)),
        (Status::UnprocessableEntity, "digest_mismatch")
    );
    assert_eq!(
        count(&client, "SELECT COUNT(*) FROM blobs WHERE kind = 'content'").await,
        0
    );
    assert_eq!(count(&client, "SELECT COUNT(*) FROM e2ee_entries").await, 0);

    // The same session still commits with the right digest.
    let (s, v) = commit(&client, &alice.token, &id, body, &blob.digest(), None).await;
    assert_eq!(s, Status::Ok, "{v}");
}

#[tokio::test]
async fn sizes_are_counted_not_taken_on_trust() {
    let tmp = tempfile::tempdir().unwrap();
    let client = server_with(
        &tmp,
        true,
        Setup {
            chunk_size_bytes: 4096,
            ..Setup::default()
        },
    )
    .await;
    let (alice, _) = e2ee_user(&client, "alice").await;
    let lib = create_library(&client, &alice).await;
    let file = child_of(&lib.root, new_id());
    let blob = encrypt_version(&file, new_id(), &data(10_000, 3));

    // Too big for the server, or smaller than any blob.
    let (s, _) = start_upload(&client, &alice, &lib, &blob, 50 << 20).await;
    assert_eq!(s, Status::PayloadTooLarge);
    let (s, v) = start_upload(&client, &alice, &lib, &blob, 10).await;
    assert_eq!((s, code(&v)), (Status::UnprocessableEntity, "malformed"));

    // Chunks have to be exactly what the declared size gives.
    let (_, up) = start_upload(&client, &alice, &lib, &blob, blob.bytes.len()).await;
    let id = up["upload_id"].as_str().unwrap();
    let (s, _) = put_chunk(&client, &alice.token, id, 0, &blob.bytes[..100]).await;
    assert_eq!(s, Status::UnprocessableEntity);
    let last = blob.bytes.len().div_ceil(4096);
    let (s, _) = put_chunk(&client, &alice.token, id, last, &blob.bytes[..4096]).await;
    assert_eq!(s, Status::UnprocessableEntity);
    // Not everything there yet.
    let (s, v) = commit(
        &client,
        &alice.token,
        id,
        new_file_body(&alice, &lib.root, &file, &blob, "a"),
        &blob.digest(),
        None,
    )
    .await;
    assert_eq!((s, code(&v)), (Status::Conflict, "upload_incomplete"));
    assert!(!v["error"]["details"]["missing"]
        .as_array()
        .unwrap()
        .is_empty());

    // Declaring less than the blob: what arrives isn't a valid layout (a
    // last chunk shorter than its tag).
    let file2 = child_of(&lib.root, new_id());
    let blob2 = encrypt_version(&file2, new_id(), &data(10_000, 8));
    let h = irondrive_crypto::format::header::Header::parse(&blob2.bytes)
        .unwrap()
        .len();
    let short = h + 10;
    let (s, up) = start_upload(&client, &alice, &lib, &blob2, short).await;
    assert_eq!(s, Status::Ok, "{up}");
    send_all(&client, &alice.token, &up, &blob2.bytes[..short]).await;
    let digest = format!("sha-256=:{}:", b(&sha(&blob2.bytes[..short])));
    let body = new_file_body(&alice, &lib.root, &file2, &blob2, "b");
    let id = up["upload_id"].as_str().unwrap();
    let (s, v) = commit(&client, &alice.token, id, body, &digest, None).await;
    assert_eq!(
        (s, code(&v)),
        (Status::UnprocessableEntity, "invalid_layout"),
        "{v}"
    );
}

fn clone_blob(b: &Blob) -> Blob {
    Blob {
        entry: b.entry,
        version: b.version,
        bytes: b.bytes.clone(),
        chain: b.chain.clone(),
    }
}

#[tokio::test]
async fn the_header_must_name_the_upload_and_carry_its_metadata() {
    let tmp = tempfile::tempdir().unwrap();
    let client = server(&tmp, true).await;
    let (alice, _) = e2ee_user(&client, "alice").await;
    let lib = create_library(&client, &alice).await;
    let file = child_of(&lib.root, new_id());
    let blob = encrypt_version(&file, new_id(), b"hello");

    // A session for another version ID than the one in the header.
    let other = Blob {
        version: new_id(),
        ..clone_blob(&blob)
    };
    let id = staged(&client, &alice, &lib, &other).await;
    let body = new_file_body(&alice, &lib.root, &file, &blob, "a");
    let (s, v) = commit(&client, &alice.token, &id, body, &blob.digest(), None).await;
    assert_eq!(
        (s, code(&v)),
        (Status::UnprocessableEntity, "version_id_mismatch")
    );

    // enc_meta that isn't the header's.
    let id = staged(&client, &alice, &lib, &blob).await;
    let mut body = new_file_body(&alice, &lib.root, &file, &blob, "a");
    let mut meta = blob.enc_meta();
    meta[20] ^= 1;
    body["version"]["enc_meta"] = json!(b(&meta));
    let (s, v) = commit(&client, &alice.token, &id, body, &blob.digest(), None).await;
    assert_eq!(
        (s, code(&v)),
        (Status::UnprocessableEntity, "metadata_mismatch")
    );
}

#[tokio::test]
async fn the_key_chain_must_be_the_stored_key_versions() {
    let tmp = tempfile::tempdir().unwrap();
    let client = server(&tmp, true).await;
    let (alice, _) = e2ee_user(&client, "alice").await;
    let lib = create_library(&client, &alice).await;
    let docs = folder(&client, &alice, &lib.root, "Docs").await;

    // The client claims a different key for Docs than the one stored.
    let mut fake = docs.clone();
    fake.key = irondrive_crypto::Key::generate().unwrap();
    fake.chain[0] = record(
        ChainKind::NodeKey,
        (&fake.key, docs.id, 1),
        (&lib.root.key, lib.id, 1),
    );
    let file = child_of(&fake, new_id());
    let blob = encrypt_version(&file, new_id(), b"secret");
    let id = staged(&client, &alice, &lib, &blob).await;
    let body = new_file_body(&alice, &fake, &file, &blob, "a");
    let (s, v) = commit(&client, &alice.token, &id, body, &blob.digest(), None).await;
    assert_eq!(
        (s, code(&v)),
        (Status::UnprocessableEntity, "key_chain_mismatch"),
        "{v}"
    );

    // A kind 1 record in the body that isn't the header's first one.
    let file = child_of(&docs, new_id());
    let blob = encrypt_version(&file, new_id(), b"secret");
    let id = staged(&client, &alice, &lib, &blob).await;
    let other = encrypt_version(&file, blob.version, b"other");
    let mut body = new_file_body(&alice, &docs, &file, &blob, "a");
    body["version"]["key_record"] = json!(b(&other.chain[0].to_bytes()));
    let (s, v) = commit(&client, &alice.token, &id, body, &blob.digest(), None).await;
    assert_eq!(
        (s, code(&v)),
        (Status::UnprocessableEntity, "key_chain_mismatch"),
        "{v}"
    );
}

#[tokio::test]
async fn writes_below_a_moved_folder_need_current_keys() {
    let tmp = tempfile::tempdir().unwrap();
    let client = server(&tmp, true).await;
    let (alice, _) = e2ee_user(&client, "alice").await;
    let lib = create_library(&client, &alice).await;
    let a = folder(&client, &alice, &lib.root, "A").await;
    let b_folder = folder(&client, &alice, &lib.root, "B").await;
    let inner = folder(&client, &alice, &a, "inner").await;

    // Move A into B.
    let a2 = a.rekeyed(&b_folder);
    let mut body = super::drive::name_json(&b_folder, a.id, "A");
    body["parent_id"] = json!(b_folder.hyph());
    body["key"] = json!(b(&a2.chain[0].to_bytes()));
    let tag = etag_of(&client, &alice.token, &a.hyph()).await;
    let url = format!("/api/v1/e2ee/entries/{}", a.hyph());
    let (s, v) = call(
        &client,
        &alice.token,
        Method::Patch,
        &url,
        Some(body),
        &[("If-Match", tag)],
    )
    .await;
    assert_eq!(s, Status::Ok, "{v}");

    // A file in "inner" through A's old key version is refused.
    let file = child_of(&inner, new_id());
    let blob = encrypt_version(&file, new_id(), b"x");
    let id = staged(&client, &alice, &lib, &blob).await;
    let body = new_file_body(&alice, &inner, &file, &blob, "f");
    let (s, v) = commit(&client, &alice.token, &id, body, &blob.digest(), None).await;
    assert_eq!((s, code(&v)), (Status::Conflict, "stale_key"), "{v}");

    // After "inner" gets a key version under A's new one, it works.
    let inner2 = inner.rekeyed(&a2);
    let url = format!("/api/v1/e2ee/entries/{}/keys", inner.hyph());
    let (s, v) = call(
        &client,
        &alice.token,
        Method::Post,
        &url,
        Some(json!({ "keys": [b(&inner2.chain[0].to_bytes())] })),
        &[],
    )
    .await;
    assert_eq!(s, Status::Ok, "{v}");
    let (_, committed) = upload_new(&client, &alice, &lib, &inner2, "f", b"x").await;
    assert_eq!(
        download(&client, &alice, &lib, &committed["version"]).await,
        b"x"
    );
}

#[tokio::test]
async fn the_author_signs_every_version() {
    let tmp = tempfile::tempdir().unwrap();
    let client = server(&tmp, true).await;
    let (alice, _) = e2ee_user(&client, "alice").await;
    let lib = create_library(&client, &alice).await;
    let file = child_of(&lib.root, new_id());
    let blob = encrypt_version(&file, new_id(), b"signed");
    let id = staged(&client, &alice, &lib, &blob).await;
    let mut body = new_file_body(&alice, &lib.root, &file, &blob, "a");
    // Signed for another previous version than the one sent.
    body["version"]["previous_version_id"] = json!(new_id().to_hyphenated());
    let (s, v) = commit(&client, &alice.token, &id, body, &blob.digest(), None).await;
    assert_eq!(
        (s, code(&v)),
        (Status::UnprocessableEntity, "bad_signature")
    );
}

#[tokio::test]
async fn chunks_can_be_sent_again_only_unchanged_and_resuming_sees_them() {
    let tmp = tempfile::tempdir().unwrap();
    let client = server_with(
        &tmp,
        true,
        Setup {
            chunk_size_bytes: 4096,
            ..Setup::default()
        },
    )
    .await;
    let (alice, _) = e2ee_user(&client, "alice").await;
    let lib = create_library(&client, &alice).await;
    let file = child_of(&lib.root, new_id());
    let blob = encrypt_version(&file, new_id(), &data(9000, 4));
    let (_, up) = start_upload(&client, &alice, &lib, &blob, blob.bytes.len()).await;
    let id = up["upload_id"].as_str().unwrap();
    let first = &blob.bytes[..4096];
    let (s, v) = put_chunk(&client, &alice.token, id, 0, first).await;
    assert_eq!(s, Status::Ok);
    assert_eq!(v["sha256"], hex::encode(sha(first)));
    let (s, _) = put_chunk(&client, &alice.token, id, 0, first).await;
    assert_eq!(s, Status::Ok, "the same bytes again are fine");
    let mut changed = first.to_vec();
    changed[0] ^= 1;
    let (s, v) = put_chunk(&client, &alice.token, id, 0, &changed).await;
    assert_eq!((s, code(&v)), (Status::Conflict, "chunk_differs"));

    // What a resuming client compares with.
    let (s, v) = get_json(&client, &alice.token, &format!("/api/v1/e2ee/uploads/{id}")).await;
    assert_eq!(s, Status::Ok);
    assert_eq!(v["state"], "uploading");
    assert_eq!(v["received"].as_array().unwrap().len(), 1);
    assert_eq!(v["received"][0]["sha256"], hex::encode(sha(first)));
}

#[tokio::test]
async fn a_taken_name_keeps_the_uploaded_blob_for_another_try() {
    let tmp = tempfile::tempdir().unwrap();
    let client = server(&tmp, true).await;
    let (alice, _) = e2ee_user(&client, "alice").await;
    let lib = create_library(&client, &alice).await;
    let (existing, _) = upload_new(&client, &alice, &lib, &lib.root, "notes.txt", b"first").await;

    let file = child_of(&lib.root, new_id());
    let blob = encrypt_version(&file, new_id(), b"second");
    let id = staged(&client, &alice, &lib, &blob).await;
    let body = new_file_body(&alice, &lib.root, &file, &blob, "notes.txt");
    let (s, v) = commit(&client, &alice.token, &id, body, &blob.digest(), None).await;
    assert_eq!((s, code(&v)), (Status::Conflict, "name_taken"));
    assert_eq!(v["error"]["details"]["existing_id"], existing.hyph());
    let (_, up) = get_json(&client, &alice.token, &format!("/api/v1/e2ee/uploads/{id}")).await;
    assert_eq!(up["state"], "assembled");

    // Same upload, another name: nothing is sent again.
    let body = new_file_body(&alice, &lib.root, &file, &blob, "notes (2).txt");
    let (s, v) = commit(&client, &alice.token, &id, body, &blob.digest(), None).await;
    assert_eq!(s, Status::Ok, "{v}");
    assert_eq!(
        download(&client, &alice, &lib, &v["version"]).await,
        b"second"
    );
    // A committed session is closed.
    let body = new_file_body(&alice, &lib.root, &file, &blob, "notes (3).txt");
    let (s, v) = commit(&client, &alice.token, &id, body, &blob.digest(), None).await;
    assert_eq!((s, code(&v)), (Status::Gone, "upload_closed"));
}

#[tokio::test]
async fn quota_counts_ciphertext_and_open_uploads() {
    let tmp = tempfile::tempdir().unwrap();
    let client = server(&tmp, true).await;
    let (alice, _) = e2ee_user(&client, "alice").await;
    let lib = create_library(&client, &alice).await;
    let (_, committed) = upload_new(&client, &alice, &lib, &lib.root, "a", &data(20_000, 5)).await;
    let stored = committed["version"]["size"].as_i64().unwrap();
    let (_, v) = get_json(&client, &alice.token, "/api/v1/e2ee/library").await;
    assert_eq!(v["stored_bytes"], stored);

    // Room for one more upload of that size, not two.
    let pool = client.rocket().state::<DbPool>().unwrap();
    let config = client.rocket().state::<crate::config::AppConfig>().unwrap();
    let used = crate::services::quota_service::usage_for_user(pool, config, &alice.user_id, None)
        .await
        .unwrap()
        .total();
    assert!(used >= stored as u64);
    sqlx::query("UPDATE users SET quota_bytes = ? WHERE id = ?")
        .bind(used as i64 + stored + 100)
        .bind(&alice.user_id)
        .execute(pool)
        .await
        .unwrap();
    let file = child_of(&lib.root, new_id());
    let one = encrypt_version(&file, new_id(), &data(20_000, 6));
    let (s, up) = start_upload(&client, &alice, &lib, &one, one.bytes.len()).await;
    assert_eq!(s, Status::Ok, "{up}");
    let other = encrypt_version(&child_of(&lib.root, new_id()), new_id(), &data(20_000, 7));
    let (s, v) = start_upload(&client, &alice, &lib, &other, other.bytes.len()).await;
    assert_eq!(
        (s, code(&v)),
        (Status::InsufficientStorage, "quota_exceeded")
    );
    // Cancelling gives the room back.
    let (s, _) = call(
        &client,
        &alice.token,
        Method::Delete,
        &format!("/api/v1/e2ee/uploads/{}", up["upload_id"].as_str().unwrap()),
        None,
        &[],
    )
    .await;
    assert_eq!(s, Status::Ok);
    let (s, _) = start_upload(&client, &alice, &lib, &other, other.bytes.len()).await;
    assert_eq!(s, Status::Ok);
}
