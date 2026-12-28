//! More data safety for E2EE files: what background work does when the
//! database changed after it listed what to do, and when the blob store
//! isn't there.

use std::path::{Path, PathBuf};

use rocket::http::{Method, Status};
use rocket::local::asynchronous::Client;
use rocket::serde::json::serde_json::json;

use super::client::{new_id, Account};
use super::drive::{
    call, child_of, create_library, download, encrypt_version, new_file_json, send_all,
    start_upload, upload_new, version_json, Lib,
};
use super::files::etag_of;
use super::{code, e2ee_user, server};
use crate::config::AppConfig;
use crate::db::DbPool;
use crate::services::background::e2ee_upkeep;
use crate::services::blobs::{self, Blobs, Reader};
use crate::services::e2ee::tree::Container;
use crate::services::e2ee::{entries, keyring, library, scan, uploads};

fn pool(client: &Client) -> &DbPool {
    client.rocket().state::<DbPool>().unwrap()
}

fn store(client: &Client) -> Blobs {
    Blobs::local(client.rocket().state::<AppConfig>().unwrap())
}

fn store_dir(client: &Client) -> PathBuf {
    Path::new(&client.rocket().state::<AppConfig>().unwrap().data_dir).join("blobs")
}

async fn scalar(client: &Client, sql: &str) -> i64 {
    sqlx::query_scalar(sqlx::AssertSqlSafe(sql.to_string()))
        .fetch_one(pool(client))
        .await
        .unwrap()
}

async fn container(client: &Client, lib: &Lib) -> Container {
    let row = library::find(pool(client), &lib.id.to_hyphenated())
        .await
        .unwrap()
        .unwrap();
    Container::library(&row)
}

async fn to_trash(client: &Client, account: &Account, id: &str) {
    let tag = etag_of(client, &account.token, id).await;
    let (s, v) = call(
        client,
        &account.token,
        Method::Delete,
        &format!("/api/v1/e2ee/entries/{id}"),
        None,
        &[("If-Match", tag)],
    )
    .await;
    assert_eq!(s, Status::Ok, "{v}");
}

#[tokio::test]
async fn a_purge_keeps_what_was_restored_or_trashed_again_meanwhile() {
    let tmp = tempfile::tempdir().unwrap();
    let client = server(&tmp, true).await;
    let (alice, _) = e2ee_user(&client, "alice").await;
    let lib = create_library(&client, &alice).await;
    let (file, committed) = upload_new(&client, &alice, &lib, &lib.root, "a", b"keep").await;
    let c = container(&client, &lib).await;

    // "Empty the trash" listed it; then it was restored before its turn.
    to_trash(&client, &alice, &file.hyph()).await;
    let (s, _) = call(
        &client,
        &alice.token,
        Method::Post,
        &format!("/api/v1/e2ee/entries/{}/restore", file.hyph()),
        None,
        &[],
    )
    .await;
    assert_eq!(s, Status::Ok);
    let mut tx = pool(&client).begin().await.unwrap();
    let n = entries::purge_if_trashed(&mut tx, &c, &file.hyph(), None, "trash_emptied")
        .await
        .unwrap();
    tx.commit().await.unwrap();
    assert_eq!(n, 0, "a restored entry isn't purged");
    assert_eq!(
        download(&client, &alice, &lib, &committed["version"]).await,
        b"keep"
    );

    // The retention purge listed it as old; it was restored and trashed
    // again since, so its retention starts over.
    to_trash(&client, &alice, &file.hyph()).await;
    let mut tx = pool(&client).begin().await.unwrap();
    let n = entries::purge_if_trashed(
        &mut tx,
        &c,
        &file.hyph(),
        Some("2000-01-01T00:00:00Z"),
        "trash_expired",
    )
    .await
    .unwrap();
    tx.commit().await.unwrap();
    assert_eq!(n, 0, "trashed after the cutoff");
    assert_eq!(
        scalar(
            &client,
            "SELECT COUNT(*) FROM blobs WHERE released_at IS NOT NULL"
        )
        .await,
        0
    );

    // Still in the trash when its turn comes: purged.
    let mut tx = pool(&client).begin().await.unwrap();
    let n = entries::purge_if_trashed(&mut tx, &c, &file.hyph(), None, "trash_emptied")
        .await
        .unwrap();
    tx.commit().await.unwrap();
    assert_eq!(n, 1);
    assert_eq!(
        scalar(&client, "SELECT COUNT(*) FROM e2ee_entries").await,
        0
    );
}

#[tokio::test]
async fn releasing_an_upload_releases_the_blob_it_has_now() {
    let tmp = tempfile::tempdir().unwrap();
    let client = server(&tmp, true).await;
    let (alice, _) = e2ee_user(&client, "alice").await;
    let lib = create_library(&client, &alice).await;
    upload_new(&client, &alice, &lib, &lib.root, "taken", b"x").await;

    // An upload that got its blob, then `409 name_taken`.
    let other = child_of(&lib.root, new_id());
    let blob = encrypt_version(&other, new_id(), b"staged");
    let (_, up) = start_upload(&client, &alice, &lib, &blob, blob.bytes.len()).await;
    let id = up["upload_id"].as_str().unwrap().to_string();
    // What a cancel or the expiry sweep read before the commit assembled it.
    let before = uploads::find(pool(&client), &id).await.unwrap().unwrap();
    assert_eq!(before.blob_id, None);
    send_all(&client, &alice.token, &up, &blob.bytes).await;
    let body = json!({
        "version": version_json(&alice, &blob, None),
        "entry": new_file_json(&lib.root, &other, "taken"),
    });
    let (s, v) = super::drive::commit(&client, &alice.token, &id, body, &blob.digest(), None).await;
    assert_eq!((s, code(&v)), (Status::Conflict, "name_taken"));
    let now = uploads::find(pool(&client), &id).await.unwrap().unwrap();
    assert!(now.blob_id.is_some());

    let mut tx = pool(&client).begin().await.unwrap();
    assert!(uploads::release_in(&mut tx, &before, "upload_cancelled")
        .await
        .unwrap());
    tx.commit().await.unwrap();
    // The staged blob is released, so it stops counting and GC can take it.
    assert_eq!(
        scalar(
            &client,
            "SELECT COUNT(*) FROM blobs WHERE kind = 'content' AND released_at IS NOT NULL"
        )
        .await,
        1
    );
    let config = client.rocket().state::<AppConfig>().unwrap();
    let usage =
        crate::services::quota_service::usage_for_user(pool(&client), config, &alice.user_id, None)
            .await
            .unwrap();
    assert_eq!(
        usage.e2ee as i64,
        scalar(
            &client,
            "SELECT size FROM blobs WHERE kind = 'content' AND released_at IS NULL"
        )
        .await,
        "only the committed file counts"
    );
}

#[tokio::test]
async fn the_keyring_steps_over_an_object_a_crash_left_behind() {
    let tmp = tempfile::tempdir().unwrap();
    let client = server(&tmp, true).await;
    let (alice, _) = e2ee_user(&client, "alice").await;
    let seq = scalar(&client, "SELECT MAX(seq) FROM e2ee_keyrings").await;

    // A refresh wrote the next object, then the server stopped before its
    // row was added.
    let orphan = blobs::keyring_key(&alice.user_id, seq + 1);
    let reader: Reader = Box::pin(&b"left over"[..]);
    let sha = super::drive::sha(b"left over");
    store(&client)
        .store()
        .put(&orphan, reader, 9, sha)
        .await
        .unwrap();
    // The keys changed since the newest object.
    sqlx::query("UPDATE e2ee_keyrings SET digest = 'changed' WHERE seq = ?")
        .bind(seq)
        .execute(pool(&client))
        .await
        .unwrap();

    let written = keyring::refresh(pool(&client), store(&client).store(), &alice.user_id)
        .await
        .unwrap();
    assert!(written, "the keyring is still written");
    assert_eq!(
        scalar(&client, "SELECT MAX(seq) FROM e2ee_keyrings").await,
        seq + 2
    );
    // The leftover is kept and reported, not deleted.
    assert!(store_dir(&client).join("objects").join(&orphan).exists());
    let r = scan::scan(pool(&client), store(&client).store(), "admin_scan")
        .await
        .unwrap();
    assert_eq!(r.unknown, 1, "{r:?}");
}

#[tokio::test]
async fn a_store_that_isnt_there_is_never_scanned_cleaned_or_written() {
    let tmp = tempfile::tempdir().unwrap();
    let client = server(&tmp, true).await;
    let (alice, _) = e2ee_user(&client, "alice").await;
    let lib = create_library(&client, &alice).await;
    let (_, committed) = upload_new(&client, &alice, &lib, &lib.root, "a", b"safe").await;
    let config = client.rocket().state::<AppConfig>().unwrap().clone();

    // The volume goes away while the server runs.
    let dir = store_dir(&client);
    let away = dir.with_extension("away");
    std::fs::rename(&dir, &away).unwrap();

    // The scan stops instead of recording every blob as missing.
    let err = scan::scan(pool(&client), store(&client).store(), "admin_scan")
        .await
        .unwrap_err();
    assert_eq!(err.code(), "blob_store_unavailable");
    assert_eq!(
        scalar(&client, "SELECT COUNT(*) FROM integrity_events").await,
        0
    );

    // An upload can't commit into a new, empty store under the mount point.
    let file = child_of(&lib.root, new_id());
    let blob = encrypt_version(&file, new_id(), b"lost?");
    let (_, up) = start_upload(&client, &alice, &lib, &blob, blob.bytes.len()).await;
    send_all(&client, &alice.token, &up, &blob.bytes).await;
    let body = json!({
        "version": version_json(&alice, &blob, None),
        "entry": new_file_json(&lib.root, &file, "b"),
    });
    let (s, _) = super::drive::commit(
        &client,
        &alice.token,
        up["upload_id"].as_str().unwrap(),
        body.clone(),
        &blob.digest(),
        None,
    )
    .await;
    assert_eq!(s, Status::InternalServerError);
    assert!(!dir.exists(), "no store is started where the volume was");
    assert_eq!(
        scalar(&client, "SELECT COUNT(*) FROM e2ee_versions").await,
        1
    );

    // Upkeep skips everything, even with releases long due.
    sqlx::query("UPDATE e2ee_uploads SET expires_at = '2000-01-01T00:00:00Z'")
        .execute(pool(&client))
        .await
        .unwrap();
    e2ee_upkeep::run_once(pool(&client), &config, store(&client).store()).await;
    assert_eq!(
        scalar(
            &client,
            "SELECT COUNT(*) FROM e2ee_uploads WHERE state = 'released'"
        )
        .await,
        0
    );

    // Back again: everything is there, and the upload commits.
    std::fs::rename(&away, &dir).unwrap();
    sqlx::query("UPDATE e2ee_uploads SET expires_at = '2999-01-01T00:00:00Z'")
        .execute(pool(&client))
        .await
        .unwrap();
    assert_eq!(
        download(&client, &alice, &lib, &committed["version"]).await,
        b"safe"
    );
    let (s, v) = super::drive::commit(
        &client,
        &alice.token,
        up["upload_id"].as_str().unwrap(),
        body,
        &blob.digest(),
        None,
    )
    .await;
    assert_eq!(s, Status::Ok, "{v}");
}
