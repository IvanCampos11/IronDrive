//! `irondrive backup restore` against the local S3 stand-in.

use std::path::{Path, PathBuf};

use sha2::{Digest, Sha256};

use super::file_backup::{sealed, server, sha, Server};
use crate::backup::files::restore::{self, Restored, SetRef, PARTIAL};
use crate::backup::files::{self, Report};
use crate::services::blobs::{self, BlobStore, LocalStore};

impl Server {
    async fn restore_with(
        &self,
        config: &crate::backup::BackupConfig,
        wanted: &str,
        dest: &Path,
    ) -> Result<Restored, String> {
        let bucket = config.s3.as_ref().unwrap();
        restore::restore(bucket, config.archive_keys(&self.app), wanted, dest)
            .await
            .map_err(|e| e.to_string())
    }

    async fn restore(&self, dest: &Path) -> Result<Restored, String> {
        self.restore_with(&self.config, "latest", dest).await
    }

    fn dest(&self, name: &str) -> PathBuf {
        self.tmp.path().join(name)
    }

    /// The bucket name of the object holding `bytes`.
    fn object(&self, bytes: &[u8]) -> String {
        let hash = sha(bytes);
        self.remote(&format!("objects/{}/{hash}", &hash[..2]))[0].clone()
    }

    async fn sets(&self) -> Vec<SetRef> {
        restore::list_sets(self.config.s3.as_ref().unwrap())
            .await
            .unwrap()
    }
}

fn read(dest: &Path, relative: &str) -> Vec<u8> {
    std::fs::read(dest.join("data").join(relative)).unwrap()
}

fn problems(restored: &Restored) -> Vec<(&str, &str)> {
    restored
        .problems
        .iter()
        .map(|(path, why)| (path.as_str(), why.as_str()))
        .collect()
}

#[tokio::test]
async fn a_set_restores_the_database_and_every_file() {
    let server = server().await;
    let (a, b) = (sealed("alpha"), sealed("beta"));
    server.write("spaces/s1/plans/a.txt", &a);
    server.write("spaces/s1/copy of a.txt", &a);
    server.write("spaces/s1/.trash/1/b.txt", &b);
    server.write("spaces/s1/.irondrive.meta", b"type = \"space\"");
    std::fs::create_dir_all(server.path("spaces/s1/empty")).unwrap();

    let store = LocalStore::new(server.path("blobs"));
    blobs::check_identity(&server.pool, &store)
        .await
        .unwrap()
        .unwrap();
    let blob = b"ciphertext".as_slice();
    store
        .put(
            "content/11/11",
            Box::pin(std::io::Cursor::new(blob.to_vec())),
            blob.len() as u64,
            Sha256::digest(blob).into(),
        )
        .await
        .unwrap();
    sqlx::query(
        "INSERT INTO blobs (id, store, key, kind, owner_type, owner_id, size, sha256)
         VALUES ('11', 'local', 'content/11/11', 'content', 'e2ee_library', 'l', ?, ?)",
    )
    .bind(blob.len() as i64)
    .bind(sha(blob))
    .execute(&server.pool)
    .await
    .unwrap();
    let first: Report = server.run().await.unwrap();
    assert_eq!(server.sets().await.len(), 1);

    let dest = server.dest("restored");
    let before = server.s3.names();
    let restored = server.restore(&dest).await.unwrap();
    assert_eq!(restored.files, 4);
    assert_eq!(restored.bytes, first.bytes);
    assert_eq!(problems(&restored), []);
    assert_eq!(read(&dest, "spaces/s1/plans/a.txt"), a);
    assert_eq!(read(&dest, "spaces/s1/copy of a.txt"), a);
    assert_eq!(read(&dest, "spaces/s1/.trash/1/b.txt"), b);
    assert_eq!(
        read(&dest, "spaces/s1/.irondrive.meta"),
        b"type = \"space\""
    );
    assert_eq!(read(&dest, "blobs/objects/content/11/11"), blob);
    assert!(dest.join("data/blobs/irondrive-store.json").is_file());
    assert!(dest.join("data/spaces/s1/empty").is_dir());
    assert!(!dest.join(PARTIAL).exists());
    // The bucket was only read.
    assert_eq!(server.s3.names(), before);

    // The restored volumes are a server the next backup accepts once told to.
    let mut app = server.app.clone();
    app.db_dir = dest.join("db").to_str().unwrap().into();
    app.data_dir = dest.join("data").to_str().unwrap().into();
    let pool = crate::db::init_pool(&app.db_url()).await.unwrap();
    let error = files::make_set(&pool, &app, &server.config, false)
        .await
        .unwrap_err()
        .to_string();
    assert!(error.contains("--take-over"), "{error}");
    let after = files::make_set(&pool, &app, &server.config, true)
        .await
        .unwrap();
    assert_eq!((after.files, after.uploaded), (4, 0));
}

#[tokio::test]
async fn missing_and_damaged_objects_are_listed_and_the_rest_restored() {
    let server = server().await;
    let (gone, changed, longer, good) = (
        sealed("gone"),
        sealed("changed"),
        sealed("longer"),
        sealed("good"),
    );
    server.write("spaces/s1/gone", &gone);
    server.write("spaces/s1/changed", &changed);
    server.write("spaces/s1/longer", &longer);
    server.write("spaces/s1/good", &good);
    server.write("spaces/s1/never", b"not an IronDrive file");
    server.run().await.unwrap();

    server.s3.remove(&server.object(&gone));
    let mut bytes = changed.clone();
    bytes[5] ^= 1;
    server.s3.insert(&server.object(&changed), &bytes);
    let mut bytes = longer.clone();
    bytes.push(0);
    server.s3.insert(&server.object(&longer), &bytes);

    let dest = server.dest("restored");
    let restored = server.restore(&dest).await.unwrap();
    assert_eq!(restored.files, 1);
    assert_eq!(
        problems(&restored),
        [
            ("spaces/s1/changed", "damaged in the bucket"),
            ("spaces/s1/gone", "missing from the bucket"),
            ("spaces/s1/longer", "damaged in the bucket"),
            (
                "spaces/s1/never",
                "not in the set: it's damaged or not an IronDrive file"
            ),
        ]
    );
    assert_eq!(read(&dest, "spaces/s1/good"), good);
    for name in ["changed", "gone", "longer"] {
        assert!(!dest.join("data/spaces/s1").join(name).exists(), "{name}");
    }
}

#[tokio::test]
async fn a_stopped_restore_continues_where_it_was() {
    let server = server().await;
    let (a, b) = (sealed("first"), sealed("second"));
    server.write("spaces/s1/a", &a);
    server.write("spaces/s1/b", &b);
    server.run().await.unwrap();
    let older = server.sets().await[0].clone();

    server.s3.refuse_downloads_of(Some(&sha(&b)));
    let dest = server.dest("restored");
    let error = server.restore(&dest).await.unwrap_err();
    assert!(error.contains("continue"), "{error}");
    assert!(dest.join(PARTIAL).is_dir());
    assert!(!dest.join("data").exists() && !dest.join("db").exists());

    // A newer set doesn't change what's being restored, and what arrived
    // isn't downloaded again.
    server.run().await.unwrap();
    let newer = server.sets().await[0].clone();
    assert_ne!(newer, older);
    let error = server
        .restore_with(&server.config, &newer.time, &dest)
        .await
        .unwrap_err();
    assert!(error.contains("another set"), "{error}");
    server.s3.refuse_downloads_of(Some(&sha(&a)));
    let restored = server.restore(&dest).await.unwrap();
    assert_eq!((restored.set, restored.files), (older, 2));
    assert_eq!(read(&dest, "spaces/s1/b"), b);
}

#[tokio::test]
async fn the_wrong_key_an_altered_set_or_a_used_folder_restores_nothing() {
    let server = server().await;
    server.write("spaces/s1/doc", &sealed("doc"));
    server.run().await.unwrap();

    let mut other = server.app.clone();
    other.secret_key = "some other secret".into();
    let dest = server.dest("wrong-key");
    let error = restore::restore(
        server.config.s3.as_ref().unwrap(),
        server.config.archive_keys(&other),
        "latest",
        &dest,
    )
    .await
    .unwrap_err()
    .to_string();
    assert!(error.contains("wrong key"), "{error}");
    assert!(!dest.join("data").exists() && !dest.join("db").exists());

    let used = server.dest("used");
    std::fs::create_dir_all(used.join("data")).unwrap();
    std::fs::write(used.join("data/keep"), "mine").unwrap();
    let error = server.restore(&used).await.unwrap_err();
    assert!(error.contains("isn't empty"), "{error}");
    assert_eq!(std::fs::read(used.join("data/keep")).unwrap(), b"mine");
    assert!(!used.join(PARTIAL).exists());

    for object in ["db.enc", "manifest.enc"] {
        let name = server.remote(&format!("/{object}"))[0].clone();
        let original = server.s3.get(&name).unwrap();
        let mut altered = original.clone();
        *altered.last_mut().unwrap() ^= 1;
        server.s3.insert(&name, &altered);
        let dest = server.dest(object);
        assert!(server.restore(&dest).await.is_err(), "{object}");
        assert!(!dest.join("db").exists(), "{object}");
        server.s3.insert(&name, &original);
    }
}
