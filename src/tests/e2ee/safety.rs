//! Data safety for E2EE files (storage-safety rules, e2ee.md §7.2, §14):
//! conflicts are kept, the trash and purges release only what nothing uses,
//! garbage collection waits and checks again, the integrity scan reports
//! and never deletes, and crashes or an older database lose nothing.

use std::path::{Path, PathBuf};

use rocket::http::{Method, Status};
use rocket::local::asynchronous::Client;
use rocket::serde::json::serde_json::{self, json, Value};

use super::client::{b, new_id, Account};
use super::drive::{
    call, child_of, create_library, data, download, encrypt_version, folder, get_json, name_json,
    record, send_all, start_upload, upload_new, upload_version, version_json, version_key, Lib,
};
use super::files::etag_of;
use super::{code, e2ee_user, server, server_with, Setup};
use crate::config::AppConfig;
use crate::db::DbPool;
use crate::services::background::e2ee_upkeep;
use crate::services::blobs::{gc, Blobs};
use crate::services::e2ee::scan;

fn pool(client: &Client) -> &DbPool {
    client.rocket().state::<DbPool>().unwrap()
}

fn blobs(client: &Client) -> Blobs {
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

/// The file of a version's blob in the local store.
async fn blob_file(client: &Client, version_id: &str) -> PathBuf {
    let key: String = sqlx::query_scalar(
        "SELECT b.key FROM blobs b JOIN e2ee_versions v ON v.blob_id = b.id WHERE v.id = ?",
    )
    .bind(version_id)
    .fetch_one(pool(client))
    .await
    .unwrap();
    store_dir(client).join("objects").join(key)
}

/// Pretend everything released happened `days` ago.
async fn age_releases(client: &Client, days: i64) {
    sqlx::query(sqlx::AssertSqlSafe(format!(
        "UPDATE blobs SET released_at = strftime('%Y-%m-%dT%H:%M:%SZ', 'now', '-{days} days')
         WHERE released_at IS NOT NULL"
    )))
    .execute(pool(client))
    .await
    .unwrap();
}

#[tokio::test]
async fn a_conflicting_upload_is_kept_and_never_overwrites() {
    let tmp = tempfile::tempdir().unwrap();
    let client = server(&tmp, true).await;
    let (alice, _) = e2ee_user(&client, "alice").await;
    let lib = create_library(&client, &alice).await;
    let (file, first) = upload_new(&client, &alice, &lib, &lib.root, "doc", b"v1").await;
    let v1 = first["version"]["id"].as_str().unwrap().to_string();
    let v1_id = irondrive_crypto::Id::parse(&v1).unwrap();

    // No If-Match: refused before anything is stored as a version.
    let (s, v) = upload_version(&client, &alice, &lib, &file, b"v2", None, Some(v1_id)).await;
    assert_eq!(
        (s, code(&v)),
        (Status::PreconditionRequired, "precondition_required")
    );
    let (s, _) = upload_version(&client, &alice, &lib, &file, b"v2", Some("*"), Some(v1_id)).await;
    assert_eq!(s, Status::PreconditionRequired, "* isn't an etag");

    // Two devices edit v1; the second one conflicts.
    let (s, v) = upload_version(&client, &alice, &lib, &file, b"v2", Some(&v1), Some(v1_id)).await;
    assert_eq!(s, Status::Ok, "{v}");
    let v2 = v["version"]["id"].as_str().unwrap().to_string();
    let (s, v) = upload_version(
        &client,
        &alice,
        &lib,
        &file,
        b"v2-other",
        Some(&v1),
        Some(v1_id),
    )
    .await;
    assert_eq!(
        (s, code(&v)),
        (Status::PreconditionFailed, "precondition_failed")
    );
    let details = &v["error"]["details"];
    assert_eq!(details["current_version_id"], v2);
    let conflict = details["conflict_version_id"].as_str().unwrap().to_string();

    let url = format!("/api/v1/e2ee/entries/{}/versions", file.hyph());
    let (_, history) = get_json(&client, &alice.token, &url).await;
    assert_eq!(history["current_version_id"], v2);
    let versions = history["versions"].as_array().unwrap();
    assert_eq!(versions.len(), 3);
    let kept = versions.iter().find(|v| v["id"] == conflict).unwrap();
    assert_eq!(kept["state"], "conflict");
    assert_eq!(download(&client, &alice, &lib, kept).await, b"v2-other");
    let (_, entry) = get_json(
        &client,
        &alice.token,
        &format!("/api/v1/e2ee/entries/{}", file.hyph()),
    )
    .await;
    assert_eq!(entry["conflicts"], 1);

    // "Use this one": a signed copy of the conflict becomes current, the
    // blob is shared, not uploaded again.
    let vk = version_key(&client, &alice, &lib, kept).await;
    let copy = copy_json(&alice, &file, &vk, kept, Some(&v2));
    let (s, v) = call(
        &client,
        &alice.token,
        Method::Post,
        &url,
        Some(copy.clone()),
        &[("If-Match", format!("\"{v2}\""))],
    )
    .await;
    assert_eq!(s, Status::Ok, "{v}");
    assert_eq!(
        download(&client, &alice, &lib, &v["version"]).await,
        b"v2-other"
    );
    assert_eq!(
        scalar(&client, "SELECT COUNT(*) FROM blobs WHERE kind = 'content'").await,
        3
    );
    // Set the conflict aside: it stays until the trash retention ends.
    let (s, _) = call(
        &client,
        &alice.token,
        Method::Delete,
        &format!("/api/v1/e2ee/versions/{conflict}"),
        None,
        &[],
    )
    .await;
    assert_eq!(s, Status::Ok);
    let current = v["version"]["id"].as_str().unwrap().to_string();
    let (s, _) = call(
        &client,
        &alice.token,
        Method::Delete,
        &format!("/api/v1/e2ee/versions/{current}"),
        None,
        &[],
    )
    .await;
    assert_eq!(
        s,
        Status::Conflict,
        "the current version can't be set aside"
    );
}

/// A copy of `source` (whose version key is `vk`) as a new version of
/// `file`, signed.
fn copy_json(
    alice: &Account,
    file: &super::drive::Node,
    vk: &irondrive_crypto::Key,
    source: &Value,
    previous: Option<&str>,
) -> Value {
    use irondrive_crypto::format::chain::ChainKind;
    use irondrive_crypto::records::VersionRecord;
    let version = new_id();
    let rec = record(
        ChainKind::VersionKey,
        (vk, version, 0),
        (&file.key, file.id, file.version),
    );
    let sha: [u8; 32] = hex::decode(source["sha256"].as_str().unwrap())
        .unwrap()
        .try_into()
        .unwrap();
    let meta = super::client::unb(&source["enc_meta"]);
    let signed = VersionRecord {
        entry_id: file.id,
        version_id: version,
        previous_version_id: previous.map(|p| irondrive_crypto::Id::parse(p).unwrap()),
        ciphertext_sha256: sha,
        meta_sha256: super::drive::sha(&meta),
        device_id: irondrive_crypto::Id::NIL,
        source_version_id: Some(
            irondrive_crypto::Id::parse(source["id"].as_str().unwrap()).unwrap(),
        ),
    };
    json!({
        "version_id": version.to_hyphenated(),
        "source_version_id": source["id"],
        "key_record": b(&rec.to_bytes()),
        "previous_version_id": previous,
        "author_sig": b(&alice.keys.signing().sign(&signed.encode())),
    })
}

#[tokio::test]
async fn trash_restore_and_delete_for_good_release_only_unused_blobs() {
    let tmp = tempfile::tempdir().unwrap();
    let client = server(&tmp, true).await;
    let (alice, _) = e2ee_user(&client, "alice").await;
    let lib = create_library(&client, &alice).await;
    let docs = folder(&client, &alice, &lib.root, "Docs").await;
    let (_, committed) = upload_new(&client, &alice, &lib, &docs, "a.txt", b"keep me").await;
    let version = committed["version"].clone();
    let path = blob_file(&client, version["id"].as_str().unwrap()).await;
    let docs_url = format!("/api/v1/e2ee/entries/{}", docs.hyph());

    // Trash needs If-Match; then Docs is gone from the root and in the trash.
    let (s, _) = call(&client, &alice.token, Method::Delete, &docs_url, None, &[]).await;
    assert_eq!(s, Status::PreconditionRequired);
    let tag = etag_of(&client, &alice.token, &docs.hyph()).await;
    let (s, v) = call(
        &client,
        &alice.token,
        Method::Delete,
        &docs_url,
        None,
        &[("If-Match", tag)],
    )
    .await;
    assert_eq!((s, v["trashed"].clone()), (Status::Ok, json!(true)));
    let root_children = format!("/api/v1/e2ee/entries/{}/children", lib.id.to_hyphenated());
    let (_, v) = get_json(&client, &alice.token, &root_children).await;
    assert!(v["entries"].as_array().unwrap().is_empty());
    let (_, v) = get_json(&client, &alice.token, "/api/v1/e2ee/trash").await;
    assert_eq!(v["entries"][0]["id"], docs.hyph());
    // Nothing can be made in a folder in the trash.
    let sub = child_of(&docs, new_id());
    let mut body = name_json(&docs, sub.id, "sub");
    body["id"] = json!(sub.hyph());
    body["key"] = json!(b(&sub.chain[0].to_bytes()));
    let (s, v) = call(
        &client,
        &alice.token,
        Method::Post,
        &format!("{docs_url}/folders"),
        Some(body),
        &[],
    )
    .await;
    assert_eq!((s, code(&v)), (Status::Conflict, "in_trash"), "{v}");

    // Restoring brings it back, its file and IDs with it.
    let (s, _) = call(
        &client,
        &alice.token,
        Method::Post,
        &format!("{docs_url}/restore"),
        None,
        &[],
    )
    .await;
    assert_eq!(s, Status::Ok);
    assert_eq!(download(&client, &alice, &lib, &version).await, b"keep me");

    // "Keep both" shares the blob with a copy elsewhere; deleting the
    // original for good keeps it, because the copy uses it.
    let copy = child_of(&lib.root, new_id());
    let mut body = name_json(&lib.root, copy.id, "copy.txt");
    body["id"] = json!(copy.hyph());
    body["key"] = json!(b(&copy.chain[0].to_bytes()));
    let vk = version_key(&client, &alice, &lib, &version).await;
    body["version"] = copy_json(&alice, &copy, &vk, &version, None);
    let (s, v) = call(
        &client,
        &alice.token,
        Method::Post,
        &format!("/api/v1/e2ee/entries/{}/files", lib.id.to_hyphenated()),
        Some(body),
        &[],
    )
    .await;
    assert_eq!(s, Status::Ok, "{v}");
    let copied = v["version"].clone();

    let tag = etag_of(&client, &alice.token, &docs.hyph()).await;
    let (s, v) = call(
        &client,
        &alice.token,
        Method::Delete,
        &format!("{docs_url}?permanent=true"),
        None,
        &[("If-Match", tag)],
    )
    .await;
    assert_eq!(s, Status::Ok, "{v}");
    assert_eq!(v["removed"], 2);
    assert_eq!(
        scalar(&client, "SELECT COUNT(*) FROM e2ee_entries").await,
        1
    );
    assert_eq!(
        scalar(
            &client,
            "SELECT COUNT(*) FROM blobs WHERE released_at IS NOT NULL"
        )
        .await,
        0
    );
    assert_eq!(download(&client, &alice, &lib, &copied).await, b"keep me");

    // Deleting the copy too releases the blob; collection waits for the
    // grace period, then deletes it.
    let copy_url = format!("/api/v1/e2ee/entries/{}", copy.hyph());
    let tag = etag_of(&client, &alice.token, &copy.hyph()).await;
    let (s, _) = call(
        &client,
        &alice.token,
        Method::Delete,
        &format!("{copy_url}?permanent=true"),
        None,
        &[("If-Match", tag)],
    )
    .await;
    assert_eq!(s, Status::Ok);
    assert_eq!(
        scalar(
            &client,
            "SELECT COUNT(*) FROM blobs WHERE released_at IS NOT NULL"
        )
        .await,
        1
    );
    let store = blobs(&client);
    let done = gc::collect(pool(&client), store.store(), gc::GRACE_DAYS)
        .await
        .unwrap();
    assert_eq!(done.deleted, 0, "not before the grace period");
    assert!(path.exists());
    age_releases(&client, gc::GRACE_DAYS + 1).await;
    let done = gc::collect(pool(&client), store.store(), gc::GRACE_DAYS)
        .await
        .unwrap();
    assert_eq!(done.deleted, 1);
    assert!(!path.exists());
}

#[tokio::test]
async fn collection_puts_back_a_released_blob_that_is_still_used() {
    let tmp = tempfile::tempdir().unwrap();
    let client = server(&tmp, true).await;
    let (alice, _) = e2ee_user(&client, "alice").await;
    let lib = create_library(&client, &alice).await;
    let (_, committed) = upload_new(&client, &alice, &lib, &lib.root, "a", b"used").await;
    // A bug (or a hand edit) released a blob a version still uses.
    sqlx::query("UPDATE blobs SET released_at = '2000-01-01T00:00:00Z', release_reason = 'bug' WHERE kind = 'content'")
        .execute(pool(&client))
        .await
        .unwrap();
    let done = gc::collect(pool(&client), blobs(&client).store(), 1)
        .await
        .unwrap();
    assert_eq!((done.deleted, done.kept), (0, 1));
    assert_eq!(
        scalar(
            &client,
            "SELECT COUNT(*) FROM blobs WHERE released_at IS NULL AND kind = 'content'"
        )
        .await,
        1
    );
    assert_eq!(
        download(&client, &alice, &lib, &committed["version"]).await,
        b"used"
    );
}

#[tokio::test]
async fn the_trash_purge_waits_for_retention_and_a_sane_clock() {
    let tmp = tempfile::tempdir().unwrap();
    let client = server(&tmp, true).await;
    let (alice, _) = e2ee_user(&client, "alice").await;
    let lib = create_library(&client, &alice).await;
    let (file, _) = upload_new(&client, &alice, &lib, &lib.root, "old", b"old").await;
    let tag = etag_of(&client, &alice.token, &file.hyph()).await;
    call(
        &client,
        &alice.token,
        Method::Delete,
        &format!("/api/v1/e2ee/entries/{}", file.hyph()),
        None,
        &[("If-Match", tag)],
    )
    .await;
    let config = client.rocket().state::<AppConfig>().unwrap().clone();

    e2ee_upkeep::run_once(pool(&client), &config, blobs(&client).store()).await;
    assert_eq!(
        scalar(&client, "SELECT COUNT(*) FROM e2ee_entries").await,
        1,
        "still in the trash"
    );

    // An entry deleted "in the future" means the clock jumped: nothing goes.
    sqlx::query("UPDATE e2ee_entries SET deleted_at = '2999-01-01T00:00:00Z'")
        .execute(pool(&client))
        .await
        .unwrap();
    e2ee_upkeep::run_once(pool(&client), &config, blobs(&client).store()).await;
    assert_eq!(
        scalar(&client, "SELECT COUNT(*) FROM e2ee_entries").await,
        1
    );

    sqlx::query(
        "UPDATE e2ee_entries SET deleted_at = strftime('%Y-%m-%dT%H:%M:%SZ', 'now', '-31 days')",
    )
    .execute(pool(&client))
    .await
    .unwrap();
    e2ee_upkeep::run_once(pool(&client), &config, blobs(&client).store()).await;
    assert_eq!(
        scalar(&client, "SELECT COUNT(*) FROM e2ee_entries").await,
        0
    );
    assert_eq!(
        scalar(
            &client,
            "SELECT COUNT(*) FROM blobs WHERE kind = 'content' AND released_at IS NOT NULL"
        )
        .await,
        1
    );
}

#[tokio::test]
async fn the_integrity_scan_reports_damage_and_deletes_nothing() {
    let tmp = tempfile::tempdir().unwrap();
    let client = server(&tmp, true).await;
    let (alice, _) = e2ee_user(&client, "alice").await;
    let lib = create_library(&client, &alice).await;
    let (_, one) = upload_new(&client, &alice, &lib, &lib.root, "one", &data(3000, 9)).await;
    let (_, two) = upload_new(&client, &alice, &lib, &lib.root, "two", &data(3000, 10)).await;
    let store = blobs(&client);
    let clean = scan::scan(pool(&client), store.store(), "admin_scan")
        .await
        .unwrap();
    assert_eq!((clean.failures, clean.unknown, clean.leftovers), (0, 0, 0));
    assert!(clean.blobs_checked >= 2);

    // Flip a bit in one blob, remove the other, drop in an object nobody
    // knows and a temp file from an interrupted write.
    let damaged = blob_file(&client, one["version"]["id"].as_str().unwrap()).await;
    let mut bytes = std::fs::read(&damaged).unwrap();
    let mid = bytes.len() / 2;
    bytes[mid] ^= 0x10;
    std::fs::write(&damaged, &bytes).unwrap();
    let missing = blob_file(&client, two["version"]["id"].as_str().unwrap()).await;
    std::fs::remove_file(&missing).unwrap();
    let stray = store_dir(&client).join("objects/content/ff/ffffffff-0000-4000-8000-000000000000");
    std::fs::create_dir_all(stray.parent().unwrap()).unwrap();
    std::fs::write(&stray, b"from a newer database").unwrap();
    let leftover = store_dir(&client).join("tmp/abc.part");
    std::fs::create_dir_all(leftover.parent().unwrap()).unwrap();
    std::fs::write(&leftover, b"half").unwrap();

    let r = scan::scan(pool(&client), store.store(), "admin_scan")
        .await
        .unwrap();
    assert_eq!((r.failures, r.unknown, r.leftovers), (2, 1, 1));
    let kinds: Vec<String> =
        sqlx::query_scalar("SELECT event_type FROM integrity_events ORDER BY event_type")
            .fetch_all(pool(&client))
            .await
            .unwrap();
    assert_eq!(
        kinds,
        [
            "blob_missing",
            "checksum_mismatch",
            "leftover",
            "unknown_blob"
        ]
    );
    // Event paths name IDs, never names.
    let paths: Vec<String> = sqlx::query_scalar(
        "SELECT file_path FROM integrity_events WHERE target_type = 'e2ee_library'",
    )
    .fetch_all(pool(&client))
    .await
    .unwrap();
    assert!(paths
        .iter()
        .all(|p| !p.contains("one") && !p.contains("two")));

    // Nothing was touched, and upkeep doesn't touch it either.
    let config = client.rocket().state::<AppConfig>().unwrap().clone();
    e2ee_upkeep::run_once(pool(&client), &config, store.store()).await;
    assert_eq!(std::fs::read(&damaged).unwrap(), bytes);
    assert!(stray.exists() && leftover.exists());
    assert_eq!(
        scalar(
            &client,
            "SELECT COUNT(*) FROM blobs WHERE kind = 'content' AND released_at IS NULL"
        )
        .await,
        2
    );
}

#[tokio::test]
async fn an_older_database_over_newer_blobs_deletes_none() {
    let tmp = tempfile::tempdir().unwrap();
    let client = server(&tmp, true).await;
    let (alice, _) = e2ee_user(&client, "alice").await;
    let lib = create_library(&client, &alice).await;
    upload_new(&client, &alice, &lib, &lib.root, "before", b"before").await;
    let copy = tmp.path().join("older.db");
    sqlx::query(sqlx::AssertSqlSafe(format!(
        "VACUUM INTO '{}'",
        copy.display()
    )))
    .execute(pool(&client))
    .await
    .unwrap();
    let (_, newer) = upload_new(&client, &alice, &lib, &lib.root, "after", b"after").await;
    let newer_file = blob_file(&client, newer["version"]["id"].as_str().unwrap()).await;
    let data_dir = PathBuf::from(&client.rocket().state::<AppConfig>().unwrap().data_dir);
    drop(client);

    // The same blob store with the database from before "after".
    let tmp2 = tempfile::tempdir().unwrap();
    let restored = server_with(
        &tmp2,
        true,
        Setup {
            data_dir: Some(data_dir),
            db_file: Some(copy),
            ..Setup::default()
        },
    )
    .await;
    let store = blobs(&restored);
    let r = scan::scan(pool(&restored), store.store(), "admin_scan")
        .await
        .unwrap();
    assert!(r.unknown >= 1, "{r:?}");
    let config = restored.rocket().state::<AppConfig>().unwrap().clone();
    e2ee_upkeep::run_once(pool(&restored), &config, store.store()).await;
    age_releases(&restored, 365).await;
    e2ee_upkeep::run_once(pool(&restored), &config, store.store()).await;
    assert!(newer_file.exists(), "the newer blob is kept");
}

async fn pending(client: &Client, config: &AppConfig, alice: &Account) -> u64 {
    crate::services::quota_service::usage_for_user(pool(client), config, &alice.user_id, None)
        .await
        .unwrap()
        .pending
}

#[tokio::test]
async fn unfinished_uploads_expire_and_give_back_their_space() {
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
    let lib: Lib = create_library(&client, &alice).await;
    let config = client.rocket().state::<AppConfig>().unwrap().clone();

    // A client that crashed half way: some chunks staged, never committed.
    let file = child_of(&lib.root, new_id());
    let blob = encrypt_version(&file, new_id(), &data(10_000, 11));
    let (_, partial) = start_upload(&client, &alice, &lib, &blob, blob.bytes.len()).await;
    let id = partial["upload_id"].as_str().unwrap().to_string();
    super::drive::put_chunk(&client, &alice.token, &id, 0, &blob.bytes[..4096]).await;
    // One that got as far as the blob, then lost its commit (`name_taken`
    // and no retry).
    upload_new(&client, &alice, &lib, &lib.root, "taken", b"x").await;
    let other = child_of(&lib.root, new_id());
    let staged = encrypt_version(&other, new_id(), b"orphan");
    let (_, up) = start_upload(&client, &alice, &lib, &staged, staged.bytes.len()).await;
    send_all(&client, &alice.token, &up, &staged.bytes).await;
    let body = json!({
        "version": version_json(&alice, &staged, None),
        "entry": super::drive::new_file_json(&lib.root, &other, "taken"),
    });
    let staged_id = up["upload_id"].as_str().unwrap().to_string();
    let (s, _) = super::drive::commit(
        &client,
        &alice.token,
        &staged_id,
        body,
        &staged.digest(),
        None,
    )
    .await;
    assert_eq!(s, Status::Conflict);
    let staging = Path::new(&config.data_dir).join(".e2ee-uploads").join(&id);
    assert!(staging.exists());

    assert!(pending(&client, &config, &alice).await > 0);
    sqlx::query(
        "UPDATE e2ee_uploads SET expires_at = '2000-01-01T00:00:00Z' WHERE state != 'committed'",
    )
    .execute(pool(&client))
    .await
    .unwrap();
    e2ee_upkeep::run_once(pool(&client), &config, blobs(&client).store()).await;
    assert_eq!(pending(&client, &config, &alice).await, 0);
    assert!(!staging.exists(), "staged chunks of a closed upload go");
    assert_eq!(
        scalar(
            &client,
            "SELECT COUNT(*) FROM blobs WHERE kind = 'content' AND released_at IS NOT NULL"
        )
        .await,
        1
    );
    let (s, v) = get_json(
        &client,
        &alice.token,
        &format!("/api/v1/e2ee/uploads/{staged_id}"),
    )
    .await;
    assert_eq!((s, v["state"].clone()), (Status::Ok, json!("released")));
}

#[tokio::test]
async fn keyrings_follow_key_changes_into_the_blob_store() {
    let tmp = tempfile::tempdir().unwrap();
    let client = server(&tmp, true).await;
    let (alice, _) = e2ee_user(&client, "alice").await;
    let after_setup = scalar(&client, "SELECT COUNT(*) FROM e2ee_keyrings").await;
    assert_eq!(after_setup, 1);
    let lib = create_library(&client, &alice).await;
    assert_eq!(
        scalar(&client, "SELECT COUNT(*) FROM e2ee_keyrings").await,
        2
    );
    // Unchanged keys write nothing new.
    let written = crate::services::e2ee::keyring::sweep(pool(&client), blobs(&client).store())
        .await
        .unwrap();
    assert_eq!(written, 0);

    let key: String = sqlx::query_scalar(
        "SELECT b.key FROM blobs b JOIN e2ee_keyrings k ON k.blob_id = b.id ORDER BY k.seq DESC LIMIT 1",
    )
    .fetch_one(pool(&client))
    .await
    .unwrap();
    let doc: Value = serde_json::from_slice(
        &std::fs::read(store_dir(&client).join("objects").join(key)).unwrap(),
    )
    .unwrap();
    assert_eq!(doc["format"], "irondrive-keyring");
    assert_eq!(doc["library"]["id"], lib.id.to_hyphenated());
    assert_eq!(doc["slots"].as_array().unwrap().len(), 2);
    // No secrets, no password hash.
    let text = doc.to_string();
    assert!(!text.contains("password_hash") && !text.contains(&alice.password));
}
