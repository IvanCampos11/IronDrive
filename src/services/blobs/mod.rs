//! Blob stores (docs/design/storage-safety.md §6): immutable objects under
//! random keys, with the database as the source of truth for what exists.
//!
//! End-to-end encrypted files use them from the start (e2ee.md §15.1);
//! version history (#52) and the S3 backend (#85) are meant to use the same
//! trait. The rules every backend keeps:
//!
//! - [`BlobStore::put`] counts and hashes what it writes and refuses
//!   anything that isn't exactly the length and SHA-256 it was given. It
//!   returns only once the object is durable (local: temp file, fsync,
//!   rename, folder fsync; S3: a PUT with `x-amz-checksum-sha256`), and it
//!   never replaces an existing object.
//! - Nothing is rewritten in place. Deleting is only for garbage collection
//!   (`gc`), which deletes what the database released, after a grace
//!   period, and checks again under the write lock that nothing references
//!   it.
//! - A store holds a marker with the server's instance ID. A store without
//!   its marker while the database lists blobs in it, or with another
//!   server's marker, stops the server ([`check_identity`]): a wrong mount
//!   or bucket is never taken for an empty store (rule 4).
//! - Objects the database doesn't know are listed by the integrity scan and
//!   never deleted, so restoring an older database can't wipe newer
//!   uploads.

pub mod gc;
mod local;

use std::io;
use std::pin::Pin;
use std::sync::Arc;

use rocket::request::{FromRequest, Outcome, Request};
use tokio::io::AsyncRead;

use crate::config::AppConfig;
use crate::db::DbPool;

pub use local::LocalStore;

/// A stream of object bytes.
pub type Reader = Pin<Box<dyn AsyncRead + Send>>;

/// Where blobs live. Implementations must keep the rules in the module docs.
#[rocket::async_trait]
pub trait BlobStore: Send + Sync {
    /// The name stored in `blobs.store`.
    fn name(&self) -> &'static str;

    /// Store `src` as a new object at `key`. Fails, leaving nothing at
    /// `key`, unless `src` is exactly `len` bytes with SHA-256 `sha256`.
    /// Fails with [`io::ErrorKind::AlreadyExists`] if `key` exists.
    async fn put(&self, key: &str, src: Reader, len: u64, sha256: [u8; 32]) -> io::Result<()>;

    /// The object's bytes from `offset`, `len` of them or up to the end.
    /// [`io::ErrorKind::NotFound`] if there's no such object.
    async fn read(&self, key: &str, offset: u64, len: Option<u64>) -> io::Result<Reader>;

    /// The object's size, `None` if it doesn't exist.
    async fn size(&self, key: &str) -> io::Result<Option<u64>>;

    /// Delete an object (only garbage collection calls this). Deleting one
    /// that's already gone is fine.
    async fn delete(&self, key: &str) -> io::Result<()>;

    /// Every object key in the store, for the integrity scan.
    async fn list(&self) -> io::Result<Vec<String>>;

    /// Leftovers of interrupted writes (local temp files), for the scan.
    async fn leftovers(&self) -> io::Result<Vec<String>>;

    /// The instance ID in the store's marker, `None` without a marker.
    async fn marker(&self) -> io::Result<Option<String>>;

    /// Write the marker. Never replaces an existing one.
    async fn write_marker(&self, instance_id: &str) -> io::Result<()>;
}

/// The blob store this server writes to.
#[derive(Clone)]
pub struct Blobs(pub Arc<dyn BlobStore>);

impl Blobs {
    /// The local store under the data folder (`<data_dir>/blobs`).
    pub fn local(config: &AppConfig) -> Self {
        Blobs(Arc::new(LocalStore::new(
            std::path::Path::new(&config.data_dir).join("blobs"),
        )))
    }

    pub fn store(&self) -> &dyn BlobStore {
        self.0.as_ref()
    }
}

/// The managed store, or for servers that don't manage one (tests) the
/// local store from the configuration.
#[rocket::async_trait]
impl<'r> FromRequest<'r> for Blobs {
    type Error = std::convert::Infallible;

    async fn from_request(request: &'r Request<'_>) -> Outcome<Self, Self::Error> {
        let rocket = request.rocket();
        if let Some(blobs) = rocket.state::<Blobs>() {
            return Outcome::Success(blobs.clone());
        }
        match rocket.state::<AppConfig>() {
            Some(config) => Outcome::Success(Blobs::local(config)),
            None => Outcome::Forward(rocket::http::Status::InternalServerError),
        }
    }
}

/// Object key of a file blob: `content/<first two hex digits>/<id>`.
pub fn content_key(blob_id: &str) -> String {
    format!("content/{}/{blob_id}", &blob_id[..2.min(blob_id.len())])
}

/// Object key of a keyring object: `keyring/<owner>/<seq>`.
pub fn keyring_key(owner_id: &str, seq: i64) -> String {
    format!("keyring/{owner_id}/{seq:010}")
}

pub fn sha256_hex(bytes: &[u8; 32]) -> String {
    hex::encode(bytes)
}

/// Why a store can't be used.
#[derive(Debug, PartialEq, Eq)]
pub enum Mismatch {
    /// The marker names another server.
    OtherServer { found: String },
    /// No marker, but the database lists blobs in this store.
    MissingMarker { blobs: i64 },
}

impl std::fmt::Display for Mismatch {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Mismatch::OtherServer { found } => write!(
                f,
                "the blob store belongs to another IronDrive server (instance {found}). The \
                 wrong folder or bucket is configured, or the database was replaced"
            ),
            Mismatch::MissingMarker { blobs } => write!(
                f,
                "the database lists {blobs} blobs, but the blob store has no marker. The data \
                 volume is probably not mounted, or IRONDRIVE_DATA_DIR points at the wrong place"
            ),
        }
    }
}

/// This server's instance ID (migration 024).
pub async fn instance_id(pool: &DbPool) -> Result<String, sqlx::Error> {
    let value: Vec<u8> =
        sqlx::query_scalar("SELECT value FROM server_config WHERE key = 'instance_id'")
            .fetch_one(pool)
            .await?;
    Ok(String::from_utf8_lossy(&value).into_owned())
}

/// Whether `store` can be used now, without writing anything: its marker
/// names this server, or it has none and the database lists no blobs in
/// it. Background work (upkeep, the integrity scan, exports) checks this
/// first, so an unmounted volume is never read as "every blob is gone".
pub async fn usable(pool: &DbPool, store: &dyn BlobStore) -> Result<(), String> {
    let id = instance_id(pool).await.map_err(|e| e.to_string())?;
    match store.marker().await {
        Ok(Some(found)) if found == id => Ok(()),
        Ok(Some(found)) => Err(Mismatch::OtherServer { found }.to_string()),
        Ok(None) => {
            let blobs: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM blobs WHERE store = ?")
                .bind(store.name())
                .fetch_one(pool)
                .await
                .map_err(|e| e.to_string())?;
            if blobs > 0 {
                Err(Mismatch::MissingMarker { blobs }.to_string())
            } else {
                Ok(())
            }
        }
        Err(e) => Err(format!("the blob store's marker can't be read: {e}")),
    }
}

/// Check that `store` belongs to this server, writing the marker into a
/// store that has none and holds nothing the database knows about.
pub async fn check_identity(
    pool: &DbPool,
    store: &dyn BlobStore,
) -> Result<Result<(), Mismatch>, String> {
    let id = instance_id(pool).await.map_err(|e| e.to_string())?;
    match store.marker().await.map_err(|e| e.to_string())? {
        Some(found) if found == id => Ok(Ok(())),
        Some(found) => Ok(Err(Mismatch::OtherServer { found })),
        None => {
            let blobs: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM blobs WHERE store = ?")
                .bind(store.name())
                .fetch_one(pool)
                .await
                .map_err(|e| e.to_string())?;
            if blobs > 0 {
                return Ok(Err(Mismatch::MissingMarker { blobs }));
            }
            store.write_marker(&id).await.map_err(|e| e.to_string())?;
            Ok(Ok(()))
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn keys() {
        assert_eq!(
            content_key("ab12cd34-0000-4000-8000-000000000000"),
            "content/ab/ab12cd34-0000-4000-8000-000000000000"
        );
        assert_eq!(keyring_key("u1", 7), "keyring/u1/0000000007");
    }
}
