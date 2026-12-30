//! Off-site settings saved from the admin page, against a local S3 stand-in.

use rocket::http::{ContentType, Status};
use rocket::local::asynchronous::Client;

use super::fake_s3::{FakeS3, KEY_ID};
use super::page_routes::{
    alice_password, get_csrf_token, page_test_client, signed_in_with_library, test_password,
};
use crate::backup::{self, settings, BackupConfig};
use crate::config::AppConfig;
use crate::db::DbPool;

const SECRET: &str = "s3-secret-that-must-not-leak";

async fn form(client: &Client, url: &str, body: String) -> Status {
    client
        .post(url.to_string())
        .header(ContentType::Form)
        .body(body)
        .dispatch()
        .await
        .status()
}

async fn page(client: &Client, url: &str) -> (Status, String) {
    let r = client.get(url.to_string()).dispatch().await;
    let status = r.status();
    (status, r.into_string().await.unwrap_or_default())
}

fn pool(client: &Client) -> &DbPool {
    client.rocket().state::<DbPool>().unwrap()
}

fn app(client: &Client) -> AppConfig {
    client.rocket().state::<AppConfig>().unwrap().clone()
}

/// The environment's settings. Plain HTTP is allowed for the local stand-in.
fn env(tmp: &tempfile::TempDir) -> BackupConfig {
    let mut config = BackupConfig::for_tests(tmp.path().join("db/backups"));
    config.s3_allow_http = true;
    config
}

fn env_bucket(tmp: &tempfile::TempDir, s3: &FakeS3) -> BackupConfig {
    let mut config = env(tmp);
    config.s3 = Some(backup::s3::S3Config {
        bucket: "env-bucket".into(),
        endpoint: Some(backup::s3::Endpoint::parse(&s3.endpoint, true).unwrap()),
        region: "us-east-1".into(),
        prefix: None,
        access_key_id: KEY_ID.into(),
        secret_access_key: "env-secret".into(),
    });
    config
}

/// Save a bucket as the settings page would, without going through it (the
/// test server's environment doesn't allow plain HTTP).
async fn save(client: &Client, s3: &FakeS3, bucket: &str) {
    let input = settings::BucketInput {
        endpoint: &s3.endpoint,
        region: "",
        bucket,
        prefix: "srv",
        access_key_id: KEY_ID,
        secret_access_key: SECRET,
    };
    let saved = settings::prepare(&app(client), true, &input, None).unwrap();
    settings::save_bucket(pool(client), &saved).await.unwrap();
}

fn bucket_form(csrf: &str, password: &str, bucket: &str, secret: &str) -> String {
    format!(
        "csrf_token={csrf}&password={password}&endpoint=https%3A%2F%2F127.0.0.1%3A1&region=\
         &bucket={bucket}&prefix=&access_key_id={KEY_ID}&secret_access_key={secret}"
    )
}

#[tokio::test]
async fn saving_needs_the_password_and_never_shows_the_secret() {
    let tmp = tempfile::tempdir().unwrap();
    let client = page_test_client(&tmp).await;
    let csrf = signed_in_with_library(&client).await;
    let url = "/admin/backups/bucket";

    for password in ["", "wrong-password"] {
        let body = bucket_form(&csrf, password, "backups", SECRET);
        assert_eq!(form(&client, url, body).await, Status::SeeOther);
    }
    assert!(settings::saved_bucket(pool(&client))
        .await
        .unwrap()
        .is_none());

    let pw = alice_password();
    let body = bucket_form(&csrf, &pw, "backups", SECRET);
    assert_eq!(form(&client, url, body).await, Status::SeeOther);
    let stored = crate::services::settings::read(pool(&client), settings::BUCKET_KEY)
        .await
        .unwrap()
        .expect("saved");
    assert!(!String::from_utf8_lossy(&stored).contains(SECRET));

    let (status, html) = page(&client, "/admin/backups").await;
    assert_eq!(status, Status::Ok, "{html}");
    // Templates escape the slashes.
    assert!(html.contains("s3:&#x2F;&#x2F;backups&#x2F;"), "{html}");
    assert!(html.contains("File contents are not included"));
    assert!(html.contains("No backup passphrase is set"));
    assert!(!html.contains(SECRET));

    // A blank secret keeps the saved one.
    let body = bucket_form(&csrf, &pw, "renamed", "");
    assert_eq!(form(&client, url, body).await, Status::SeeOther);
    let base = env(&tmp);
    let now = settings::effective(pool(&client), &app(&client), &base).await;
    // This environment allows HTTP; the saved endpoint is HTTPS anyway.
    let bucket = now.config.s3.expect("in use");
    assert_eq!(bucket.bucket, "renamed");
    assert_eq!(bucket.secret_access_key, SECRET);

    let body = format!("csrf_token={csrf}&password={pw}");
    let url = "/admin/backups/bucket/remove";
    assert_eq!(form(&client, url, body).await, Status::SeeOther);
    assert!(settings::saved_bucket(pool(&client))
        .await
        .unwrap()
        .is_none());
}

#[tokio::test]
async fn saved_settings_override_the_environment_and_can_be_removed() {
    let tmp = tempfile::tempdir().unwrap();
    let client = page_test_client(&tmp).await;
    signed_in_with_library(&client).await;
    let s3 = FakeS3::start();
    let base = env_bucket(&tmp, &s3);
    save(&client, &s3, "saved-bucket").await;
    let _turn = backup::tests::RUN_LOCK.lock().await;

    let archive = backup::run(pool(&client), &app(&client), &base)
        .await
        .unwrap();
    let offsite = archive.offsite.expect("copied");
    assert!(offsite.ok, "{}", offsite.detail);
    let name = archive.path.file_name().unwrap().to_string_lossy();
    assert_eq!(s3.names(), [format!("saved-bucket/srv/{name}")]);
    assert_eq!(
        s3.get(&s3.names()[0]).unwrap(),
        std::fs::read(&archive.path).unwrap()
    );
    let last = backup::last_offsite(pool(&client)).await.unwrap();
    assert!(last.ok);
    assert_eq!(last.archive, name);

    settings::remove_bucket(pool(&client)).await.unwrap();
    let now = settings::effective(pool(&client), &app(&client), &base).await;
    assert_eq!(now.source, settings::Source::Environment);
    assert_eq!(now.config.s3.unwrap().bucket, "env-bucket");
}

#[tokio::test]
async fn an_unreadable_secret_is_reported_and_falls_back() {
    let tmp = tempfile::tempdir().unwrap();
    let client = page_test_client(&tmp).await;
    signed_in_with_library(&client).await;
    let s3 = FakeS3::start();
    save(&client, &s3, "saved-bucket").await;
    let mut changed = app(&client);
    changed.secret_key = "a different key".into();
    let _turn = backup::tests::RUN_LOCK.lock().await;

    // With an environment bucket, the copy goes there and says why.
    let base = env_bucket(&tmp, &s3);
    let archive = backup::run(pool(&client), &changed, &base).await.unwrap();
    let offsite = archive.offsite.expect("reported");
    assert!(!offsite.ok);
    assert!(
        offsite.detail.contains("can't be decrypted"),
        "{}",
        offsite.detail
    );
    assert!(s3.names()[0].starts_with("env-bucket/"), "{:?}", s3.names());
    assert!(!offsite.detail.contains(SECRET));

    // Without one, the local backup is still made.
    tokio::time::sleep(std::time::Duration::from_millis(1100)).await;
    let archive = backup::run(pool(&client), &changed, &env(&tmp))
        .await
        .unwrap();
    assert!(archive.path.is_file());
    let offsite = archive.offsite.expect("reported");
    assert!(!offsite.ok);
    assert!(offsite.detail.contains("not made"), "{}", offsite.detail);
}

#[tokio::test]
async fn testing_the_connection_leaves_the_bucket_as_it_was() {
    let tmp = tempfile::tempdir().unwrap();
    let s3 = FakeS3::start();
    s3.insert("env-bucket/irondrive-20200101-000000.db.enc", b"old");
    s3.insert("env-bucket/notes.txt", b"keep me");
    let config = env_bucket(&tmp, &s3);
    let bucket = config.s3.clone().unwrap();
    std::fs::create_dir_all(&config.dir).unwrap();

    let before = s3.names();
    let scratch = config.dir.clone();
    let good = bucket.clone();
    tokio::task::spawn_blocking(move || {
        backup::probe::check(&backup::s3::Bucket::new(&good), &scratch)
    })
    .await
    .unwrap()
    .unwrap();
    assert_eq!(s3.names(), before);
    assert_eq!(s3.get("env-bucket/notes.txt").unwrap(), b"keep me");
    assert_eq!(std::fs::read_dir(&config.dir).unwrap().count(), 0);

    let mut wrong = bucket;
    wrong.access_key_id = "nobody".into();
    let scratch = config.dir.clone();
    let err = tokio::task::spawn_blocking(move || {
        backup::probe::check(&backup::s3::Bucket::new(&wrong), &scratch)
    })
    .await
    .unwrap()
    .unwrap_err();
    assert!(err.contains("InvalidAccessKeyId"), "{err}");
}

#[tokio::test]
async fn a_saved_schedule_applies_and_a_new_bucket_keeps_the_newest_backup() {
    let tmp = tempfile::tempdir().unwrap();
    let client = page_test_client(&tmp).await;
    let csrf = signed_in_with_library(&client).await;
    let s3 = FakeS3::start();
    // Already in the folder, and named later than anything made now.
    s3.insert("other/srv/irondrive-29990101-000000.db.enc", b"elsewhere");
    save(&client, &s3, "other").await;

    let url = "/admin/backups/schedule";
    let body = format!("csrf_token={csrf}&password=wrong&interval_hours=6&keep=1");
    assert_eq!(form(&client, url, body).await, Status::SeeOther);
    let base = env(&tmp);
    let now = settings::effective(pool(&client), &app(&client), &base).await;
    assert_eq!((now.config.interval_hours, now.config.keep), (0, 7));

    let pw = alice_password();
    let body = format!("csrf_token={csrf}&password={pw}&interval_hours=6&keep=1");
    assert_eq!(form(&client, url, body).await, Status::SeeOther);
    let now = settings::effective(pool(&client), &app(&client), &base).await;
    assert_eq!((now.config.interval_hours, now.config.keep), (6, 1));

    let _turn = backup::tests::RUN_LOCK.lock().await;
    let archive = backup::run(pool(&client), &app(&client), &base)
        .await
        .unwrap();
    let name = archive.path.file_name().unwrap().to_string_lossy();
    assert!(s3.get(&format!("other/srv/{name}")).is_some());

    // A damaged number removes nothing.
    crate::services::settings::write(pool(&client), settings::KEEP_KEY, b"lots")
        .await
        .unwrap();
    let now = settings::effective(pool(&client), &app(&client), &base).await;
    assert_eq!(now.config.keep, 0);
    assert!(now.problem.is_some());
}

#[tokio::test]
async fn backup_settings_need_an_admin_and_a_csrf_token() {
    let tmp = tempfile::tempdir().unwrap();
    let client = page_test_client(&tmp).await;
    let csrf = signed_in_with_library(&client).await;
    let pw = alice_password();
    let posts = |csrf: &str, password: &str| {
        [
            (
                "/admin/backups/bucket",
                bucket_form(csrf, password, "backups", SECRET),
            ),
            (
                "/admin/backups/bucket/remove",
                format!("csrf_token={csrf}&password={password}"),
            ),
            ("/admin/backups/test", format!("csrf_token={csrf}")),
            (
                "/admin/backups/schedule",
                format!("csrf_token={csrf}&password={password}&interval_hours=1&keep=1"),
            ),
            (
                "/admin/backups/schedule/remove",
                format!("csrf_token={csrf}&password={password}"),
            ),
        ]
    };

    for (url, body) in posts("nope", &pw) {
        assert_eq!(form(&client, url, body).await, Status::SeeOther, "{url}");
    }
    assert!(settings::saved_bucket(pool(&client))
        .await
        .unwrap()
        .is_none());

    form(&client, "/logout", format!("csrf_token={csrf}")).await;
    assert_ne!(page(&client, "/admin/backups").await.0, Status::Ok);

    let pw = test_password(1);
    let body = serde_json::json!({
        "username": "bob", "email": "bob@example.com", "password": pw,
    });
    let r = client
        .post("/api/v1/auth/register")
        .header(ContentType::JSON)
        .body(body.to_string())
        .dispatch()
        .await;
    assert_eq!(r.status(), Status::Ok);
    let csrf = get_csrf_token(&client, "/login").await;
    let body = format!("username=bob&password={pw}&csrf_token={csrf}");
    assert_eq!(form(&client, "/login", body).await, Status::SeeOther);
    let body = format!("csrf_token={csrf}");
    assert_eq!(form(&client, "/setup", body).await, Status::SeeOther);

    assert_eq!(page(&client, "/admin/backups").await.0, Status::Forbidden);
    for (url, body) in posts(&csrf, &pw) {
        assert_eq!(form(&client, url, body).await, Status::Forbidden, "{url}");
    }
    assert!(settings::saved_bucket(pool(&client))
        .await
        .unwrap()
        .is_none());
}
