//! `irondrive backup files` against a local S3 stand-in.

use std::path::{Path, PathBuf};

use sha2::{Digest, Sha256};

use super::fake_s3::{FakeS3, KEY_ID};
use crate::backup::files::{self, manifest::Manifest, Report};
use crate::backup::{archive, s3, BackupConfig};
use crate::config::AppConfig;
use crate::db::DbPool;
use crate::services::blobs::{self, BlobStore, LocalStore};

pub(super) struct Server {
    pub(super) tmp: tempfile::TempDir,
    pub(super) app: AppConfig,
    pub(super) config: BackupConfig,
    pub(super) pool: DbPool,
    pub(super) s3: FakeS3,
}

/// A server with one space, `s1`, and a bucket.
pub(super) async fn server() -> Server {
    let tmp = tempfile::tempdir().unwrap();
    let app = crate::backup::tests::test_app_config(tmp.path().to_str().unwrap());
    std::fs::create_dir_all(&app.db_dir).unwrap();
    std::fs::create_dir_all(Path::new(&app.data_dir).join("spaces/s1")).unwrap();
    let pool = crate::db::init_pool(&app.db_url()).await.unwrap();
    crate::db::run_migrations(&pool).await.unwrap();
    sqlx::query(
        "INSERT INTO spaces (id, name, owner_type, owner_id, encrypted_data_key)
         VALUES ('s1', 'S', 'user', 'u', x'00')",
    )
    .execute(&pool)
    .await
    .unwrap();

    let s3 = FakeS3::start();
    let mut config = BackupConfig::for_tests(tmp.path().join("db/backups"));
    config.s3 = Some(s3::S3Config {
        bucket: "b".into(),
        endpoint: Some(s3::Endpoint::parse(&s3.endpoint, true).unwrap()),
        region: "us-east-1".into(),
        prefix: Some("srv".into()),
        access_key_id: KEY_ID.into(),
        secret_access_key: "secret".into(),
    });
    Server {
        tmp,
        app,
        config,
        pool,
        s3,
    }
}

/// Bytes in the shape of a server-encrypted file.
pub(super) fn sealed(content: &str) -> Vec<u8> {
    let mut bytes = b"ID\x02".to_vec();
    bytes.extend_from_slice(content.as_bytes());
    let trailer = Sha256::digest(&bytes);
    bytes.extend_from_slice(&trailer);
    bytes
}

pub(super) fn sha(bytes: &[u8]) -> String {
    hex::encode(Sha256::digest(bytes))
}

impl Server {
    pub(super) fn path(&self, relative: &str) -> PathBuf {
        Path::new(&self.app.data_dir).join(relative)
    }

    pub(super) fn write(&self, relative: &str, bytes: &[u8]) {
        let path = self.path(relative);
        std::fs::create_dir_all(path.parent().unwrap()).unwrap();
        // By rename, as the server replaces files.
        let temp = path.with_extension("tmp-write");
        std::fs::write(&temp, bytes).unwrap();
        std::fs::rename(temp, path).unwrap();
    }

    pub(super) async fn run(&self) -> Result<Report, String> {
        files::make_set(&self.pool, &self.app, &self.config, false)
            .await
            .map_err(|e| e.to_string())
    }

    /// Objects under the server's folder in the bucket whose name holds
    /// `part`, by name.
    pub(super) fn remote(&self, part: &str) -> Vec<String> {
        self.s3
            .names()
            .into_iter()
            .filter(|n| n.starts_with("b/srv/files/") && n.contains(part))
            .collect()
    }

    fn manifest(&self, report: &Report) -> Manifest {
        let name = self.remote(&format!("{}/manifest.enc", report.set));
        let sealed = self.tmp.path().join("m.enc");
        let plain = self.tmp.path().join("m.json");
        let _ = std::fs::remove_file(&sealed);
        let _ = std::fs::remove_file(&plain);
        std::fs::write(&sealed, self.s3.get(&name[0]).unwrap()).unwrap();
        archive::decrypt_file(&sealed, &plain, &self.config.archive_keys(&self.app)).unwrap();
        serde_json::from_slice(&std::fs::read(plain).unwrap()).unwrap()
    }
}

fn listed(manifest: &Manifest) -> Vec<(&str, &str)> {
    manifest
        .files
        .iter()
        .map(|f| (f.path.as_str(), f.object.sha256.as_str()))
        .collect()
}

#[tokio::test]
async fn a_set_lists_every_file_and_later_runs_upload_only_changes() {
    let server = server().await;
    let (a, b) = (sealed("alpha"), sealed("beta"));
    server.write("spaces/s1/plans/a.txt", &a);
    server.write("spaces/s1/.trash/1/b.txt", &b);
    server.write("spaces/s1/.irondrive.meta", b"type = \"space\"");
    std::fs::create_dir_all(server.path("spaces/s1/empty")).unwrap();

    let first = server.run().await.unwrap();
    assert_eq!((first.files, first.uploaded), (2, 2));
    assert!(first.skipped.is_empty());
    let manifest = server.manifest(&first);
    assert_eq!(
        listed(&manifest),
        [
            ("spaces/s1/.trash/1/b.txt", sha(&b).as_str()),
            ("spaces/s1/plans/a.txt", sha(&a).as_str()),
        ]
    );
    assert!(manifest.folders.contains(&"spaces/s1/empty".to_string()));
    assert_eq!(manifest.inline[0].path, "spaces/s1/.irondrive.meta");
    assert_eq!(manifest.counter, 1);
    // Objects hold the files as they are, under their hash.
    let object = server.remote(&format!("objects/{}/{}", &sha(&a)[..2], sha(&a)));
    assert_eq!(server.s3.get(&object[0]).unwrap(), a);
    // No name of a file appears outside the encrypted manifest.
    assert!(server.remote("a.txt").is_empty());
    assert_eq!(server.remote("/db.enc").len(), 1);

    // A rename uploads nothing; a change uploads the new bytes only.
    std::fs::rename(
        server.path("spaces/s1/plans/a.txt"),
        server.path("spaces/s1/a.txt"),
    )
    .unwrap();
    let second = server.run().await.unwrap();
    assert_eq!(second.uploaded, 0);
    server.write("spaces/s1/a.txt", &sealed("alpha, edited"));
    let third = server.run().await.unwrap();
    assert_eq!(third.uploaded, 1);
    assert_eq!(server.manifest(&third).counter, 3);
    // Nothing was removed from the bucket.
    assert_eq!(server.remote("/objects/").len(), 3);
    assert_eq!(server.remote("/manifest.enc").len(), 3);
}

#[tokio::test]
async fn a_damaged_file_is_reported_and_the_last_good_copy_stays_listed() {
    let server = server().await;
    let good = sealed("good");
    server.write("spaces/s1/doc", &good);
    server.run().await.unwrap();

    server.write("spaces/s1/doc", b"overwritten with something else");
    server.write("spaces/s1/new", b"never was a good copy");
    let report = server.run().await.unwrap();
    assert_eq!(report.uploaded, 0);
    let skipped: Vec<(&str, bool)> = report
        .skipped
        .iter()
        .map(|s| (s.path.as_str(), s.kept_earlier_copy))
        .collect();
    assert_eq!(skipped, [("spaces/s1/doc", true), ("spaces/s1/new", false)]);
    assert_eq!(
        listed(&server.manifest(&report)),
        [("spaces/s1/doc", sha(&good).as_str())]
    );
}

#[tokio::test]
async fn no_manifest_is_written_when_an_upload_or_the_source_fails() {
    let server = server().await;
    server.write("spaces/s1/doc", &sealed("doc"));
    server.s3.refuse_uploads_of(Some("/objects/"));
    assert!(server.run().await.is_err());
    assert!(server.remote("/sets/").is_empty());

    server.s3.refuse_uploads_of(None);
    std::fs::rename(server.path("spaces/s1"), server.path("away")).unwrap();
    let error = server.run().await.unwrap_err();
    assert!(error.contains("spaces"), "{error}");
    assert!(server.remote("/sets/").is_empty());

    std::fs::rename(server.path("away"), server.path("spaces/s1")).unwrap();
    assert_eq!(server.run().await.unwrap().files, 1);
}

#[tokio::test]
async fn a_restored_server_writes_nothing_until_it_takes_over() {
    let server = server().await;
    server.write("spaces/s1/doc", &sealed("doc"));
    server.run().await.unwrap();

    // As after a restore: the same database, no writer file.
    std::fs::remove_file(server.path(".file-backup-writer.json")).unwrap();
    server.write("spaces/s1/other", &sealed("other"));
    let before = server.s3.names();
    let error = server.run().await.unwrap_err();
    assert!(error.contains("--take-over"), "{error}");
    assert_eq!(server.s3.names(), before);

    let report = files::make_set(&server.pool, &server.app, &server.config, true)
        .await
        .unwrap();
    assert_eq!((report.files, report.uploaded), (2, 1));
    server.run().await.unwrap();
}

#[tokio::test]
async fn end_to_end_encrypted_blobs_are_checked_against_the_database() {
    let server = server().await;
    let store = LocalStore::new(server.path("blobs"));
    blobs::check_identity(&server.pool, &store)
        .await
        .unwrap()
        .unwrap();
    for (id, kind, key, bytes) in [
        ("11", "content", "content/11/11", b"ciphertext".as_slice()),
        ("22", "keyring", "keyring/u/0000000001", b"keys".as_slice()),
    ] {
        store
            .put(
                key,
                Box::pin(std::io::Cursor::new(bytes.to_vec())),
                bytes.len() as u64,
                Sha256::digest(bytes).into(),
            )
            .await
            .unwrap();
        sqlx::query(
            "INSERT INTO blobs (id, store, key, kind, owner_type, owner_id, size, sha256)
             VALUES (?, 'local', ?, ?, 'e2ee_library', 'l', ?, ?)",
        )
        .bind(id)
        .bind(key)
        .bind(kind)
        .bind(bytes.len() as i64)
        .bind(sha(bytes))
        .execute(&server.pool)
        .await
        .unwrap();
    }

    let report = server.run().await.unwrap();
    assert_eq!((report.files, report.uploaded), (1, 1));
    let inline: Vec<String> = server
        .manifest(&report)
        .inline
        .into_iter()
        .map(|f| f.path)
        .collect();
    assert_eq!(
        inline,
        [
            "blobs/irondrive-store.json",
            "blobs/objects/keyring/u/0000000001"
        ]
    );

    // Changed on disk, then gone: neither may end up in a set.
    let blob = "blobs/objects/content/11/11";
    server.write(blob, b"CIPHERTEXT");
    assert!(server.run().await.unwrap_err().contains("blob"));
    std::fs::remove_file(server.path(blob)).unwrap();
    assert!(server.run().await.unwrap_err().contains("blob"));
    assert_eq!(server.remote("/manifest.enc").len(), 1);
}
