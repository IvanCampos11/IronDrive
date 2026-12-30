//! Backup settings saved from the admin page.
//!
//! A saved bucket replaces every `IRONDRIVE_BACKUP_S3_*` variable except
//! `ALLOW_HTTP`, which only the environment can turn on; a saved schedule
//! replaces `IRONDRIVE_BACKUP_INTERVAL_HOURS` and `IRONDRIVE_BACKUP_KEEP`.
//! Removing them returns to the environment. Nothing is cached: [`effective`]
//! is asked before every backup, so a change applies without a restart.
//!
//! The secret access key is stored encrypted with a subkey of
//! `IRONDRIVE_SECRET_KEY`. These settings live in the database, so a server
//! rebuilt from nothing still needs the environment to reach the bucket
//! (docs/RESTORE.md).

use aes_gcm::aead::{Aead, KeyInit};
use aes_gcm::{Aes256Gcm, Key, Nonce};
use base64::Engine;
use serde::{Deserialize, Serialize};
use zeroize::Zeroizing;

use super::s3::{Endpoint, S3Config};
use super::{BackupConfig, MAX_INTERVAL_HOURS};
use crate::config::AppConfig;
use crate::db::DbPool;
use crate::errors::AppError;
use crate::services::settings as store;

pub const BUCKET_KEY: &str = "setting.backup_s3";
pub const INTERVAL_KEY: &str = "setting.backup_interval_hours";
pub const KEEP_KEY: &str = "setting.backup_keep";

/// Most archives a saved setting can ask to keep.
pub const MAX_KEEP: usize = 10_000;

/// HKDF purpose for the key that seals the secret access key.
const SEAL_PURPOSE: &str = "backup-s3-secret-v1";
const NONCE_LEN: usize = 12;

/// The saved bucket, as kept in `server_config`.
#[derive(Serialize, Deserialize)]
pub struct SavedBucket {
    pub bucket: String,
    pub endpoint: Option<String>,
    pub region: String,
    pub prefix: Option<String>,
    pub access_key_id: String,
    /// base64(nonce ‖ AES-256-GCM ciphertext) of the secret access key.
    secret: String,
}

/// What an administrator typed. Blank optional fields are unset; a blank
/// secret keeps the saved one.
pub struct BucketInput<'a> {
    pub endpoint: &'a str,
    pub region: &'a str,
    pub bucket: &'a str,
    pub prefix: &'a str,
    pub access_key_id: &'a str,
    pub secret_access_key: &'a str,
}

/// Where the bucket in use comes from.
#[derive(Debug, Clone, Copy, PartialEq)]
pub enum Source {
    /// Saved from the admin page.
    Saved,
    /// `IRONDRIVE_BACKUP_S3_*`.
    Environment,
    /// Off-site copies are off.
    None,
}

/// The settings backups run with.
pub struct Effective {
    pub config: BackupConfig,
    pub source: Source,
    /// Why saved settings couldn't be used, when they couldn't.
    pub problem: Option<String>,
}

fn seal_key(app: &AppConfig) -> Option<Zeroizing<[u8; 32]>> {
    (!app.secret_key.trim().is_empty()).then(|| Zeroizing::new(app.derive_subkey(SEAL_PURPOSE)))
}

fn seal(app: &AppConfig, secret: &str) -> Result<String, String> {
    let key = seal_key(app).ok_or("IRONDRIVE_SECRET_KEY isn't set")?;
    let cipher = Aes256Gcm::new(Key::<Aes256Gcm>::from_slice(key.as_ref()));
    let nonce: [u8; NONCE_LEN] = crate::utils::rng::random_array();
    let sealed = cipher
        .encrypt(Nonce::from_slice(&nonce), secret.as_bytes())
        .map_err(|_| "the secret access key couldn't be encrypted")?;
    let mut blob = nonce.to_vec();
    blob.extend_from_slice(&sealed);
    Ok(base64::engine::general_purpose::STANDARD.encode(blob))
}

fn open(app: &AppConfig, sealed: &str) -> Result<String, String> {
    let fail = || {
        "the saved secret access key can't be decrypted (IRONDRIVE_SECRET_KEY is missing or has changed); enter it again".to_string()
    };
    let key = seal_key(app).ok_or_else(fail)?;
    let blob = base64::engine::general_purpose::STANDARD
        .decode(sealed)
        .map_err(|_| fail())?;
    if blob.len() <= NONCE_LEN {
        return Err(fail());
    }
    let (nonce, ciphertext) = blob.split_at(NONCE_LEN);
    let cipher = Aes256Gcm::new(Key::<Aes256Gcm>::from_slice(key.as_ref()));
    let plain = cipher
        .decrypt(Nonce::from_slice(nonce), ciphertext)
        .map_err(|_| fail())?;
    String::from_utf8(plain).map_err(|_| fail())
}

/// The saved bucket, if there is one.
pub async fn saved_bucket(pool: &DbPool) -> Result<Option<SavedBucket>, String> {
    let value = store::read(pool, BUCKET_KEY)
        .await
        .map_err(|e| format!("the saved off-site settings can't be read: {e}"))?;
    value
        .map(|v| {
            serde_json::from_slice(&v)
                .map_err(|_| "the saved off-site settings are damaged; save them again".to_string())
        })
        .transpose()
}

/// A saved bucket ready to use.
fn open_bucket(app: &AppConfig, allow_http: bool, saved: SavedBucket) -> Result<S3Config, String> {
    let endpoint = saved
        .endpoint
        .as_deref()
        .map(|e| Endpoint::parse(e, allow_http))
        .transpose()?;
    Ok(S3Config {
        endpoint,
        secret_access_key: open(app, &saved.secret)?,
        bucket: saved.bucket,
        region: saved.region,
        prefix: saved.prefix,
        access_key_id: saved.access_key_id,
    })
}

/// A stored number. `Err` when a value is there but can't be used.
async fn number<T: std::str::FromStr>(pool: &DbPool, key: &str) -> Result<Option<T>, ()> {
    let Some(bytes) = store::read(pool, key).await.map_err(|_| ())? else {
        return Ok(None);
    };
    std::str::from_utf8(&bytes)
        .ok()
        .and_then(|s| s.parse().ok())
        .map(Some)
        .ok_or(())
}

/// `base` (the environment's settings) with the saved ones applied over it.
/// Never fails: what can't be used falls back to the environment and is
/// described in [`Effective::problem`].
pub async fn effective(pool: &DbPool, app: &AppConfig, base: &BackupConfig) -> Effective {
    let mut config = base.clone();
    let mut problems = Vec::new();

    match number::<u64>(pool, INTERVAL_KEY).await {
        Ok(Some(hours)) => config.interval_hours = hours.min(MAX_INTERVAL_HOURS),
        Ok(None) => {}
        Err(()) => problems.push("the saved backup interval can't be read".to_string()),
    }
    match number::<usize>(pool, KEEP_KEY).await {
        Ok(Some(keep)) => config.keep = keep,
        Ok(None) => {}
        Err(()) => {
            // Guessing a number here could delete archives.
            config.keep = 0;
            problems.push(
                "the saved number of backups to keep can't be read, so none are removed"
                    .to_string(),
            );
        }
    }

    let mut source = if config.s3.is_some() {
        Source::Environment
    } else {
        Source::None
    };
    let saved = match saved_bucket(pool).await {
        Ok(Some(saved)) => open_bucket(app, base.s3_allow_http, saved).map(Some),
        other => other.map(|_| None),
    };
    match saved {
        Ok(Some(bucket)) => {
            config.s3 = Some(bucket);
            source = Source::Saved;
        }
        Ok(None) => {}
        Err(e) => problems.push(e),
    }

    Effective {
        config,
        source,
        problem: (!problems.is_empty()).then(|| problems.join("; ")),
    }
}

/// Check what was typed and seal the secret.
pub fn prepare(
    app: &AppConfig,
    allow_http: bool,
    input: &BucketInput<'_>,
    saved: Option<&SavedBucket>,
) -> Result<SavedBucket, String> {
    let bucket = input.bucket.trim();
    let name_chars = |s: &str| {
        s.bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'-' | b'_'))
    };
    if bucket.is_empty() || bucket.len() > 255 || !name_chars(bucket) {
        return Err("Enter the bucket's name: letters, digits, dots and dashes.".into());
    }
    let region = match input.region.trim() {
        "" => "us-east-1",
        region => region,
    };
    // Part of the host name on AWS.
    if region.len() > 64 || !name_chars(region) || region.contains('.') {
        return Err("The region can only hold letters, digits and dashes.".into());
    }
    let endpoint = input.endpoint.trim();
    if endpoint.len() > 512 || endpoint.chars().any(char::is_control) {
        return Err("That isn't a valid endpoint URL.".into());
    }
    if !endpoint.is_empty() {
        Endpoint::parse(endpoint, allow_http)?;
    }
    let prefix = input.prefix.trim().trim_matches('/');
    if prefix.len() > 512
        || prefix.chars().any(char::is_control)
        || prefix.split('/').any(|part| part == "." || part == "..")
    {
        return Err("That folder name can't be used.".into());
    }
    let key_chars = |s: &str| s.len() <= 256 && s.bytes().all(|b| b.is_ascii_graphic());
    let access_key_id = input.access_key_id.trim();
    if access_key_id.is_empty() || !key_chars(access_key_id) {
        return Err("Enter the access key ID.".into());
    }
    let secret = input.secret_access_key.trim();
    let secret = if secret.is_empty() {
        let kept = saved.filter(|s| s.access_key_id == access_key_id);
        let Some(kept) = kept else {
            return Err("Enter the secret access key for this access key ID.".into());
        };
        // Fails here, not at the next backup, if it can't be opened.
        open(app, &kept.secret)?;
        kept.secret.clone()
    } else if key_chars(secret) {
        seal(app, secret)?
    } else {
        return Err("The secret access key has characters a key can't have.".into());
    };
    Ok(SavedBucket {
        bucket: bucket.to_string(),
        endpoint: (!endpoint.is_empty()).then(|| endpoint.to_string()),
        region: region.to_string(),
        prefix: (!prefix.is_empty()).then(|| prefix.to_string()),
        access_key_id: access_key_id.to_string(),
        secret,
    })
}

/// Store a bucket made by [`prepare`].
pub async fn save_bucket(pool: &DbPool, bucket: &SavedBucket) -> Result<(), AppError> {
    let json = serde_json::to_vec(bucket)
        .map_err(|e| AppError::Internal(format!("Backup settings: {e}")))?;
    store::write(pool, BUCKET_KEY, &json).await
}

/// Forget the saved bucket, returning to the environment's.
pub async fn remove_bucket(pool: &DbPool) -> Result<(), AppError> {
    store::remove(pool, BUCKET_KEY).await
}

pub async fn save_schedule(pool: &DbPool, hours: u64, keep: usize) -> Result<(), AppError> {
    store::write(pool, INTERVAL_KEY, hours.to_string().as_bytes()).await?;
    store::write(pool, KEEP_KEY, keep.to_string().as_bytes()).await
}

pub async fn remove_schedule(pool: &DbPool) -> Result<(), AppError> {
    store::remove(pool, INTERVAL_KEY).await?;
    store::remove(pool, KEEP_KEY).await
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::backup::tests::test_app_config;

    fn input<'a>(key_id: &'a str, secret: &'a str) -> BucketInput<'a> {
        BucketInput {
            endpoint: "https://s3.example.test",
            region: "",
            bucket: "backups",
            prefix: "/a/b/",
            access_key_id: key_id,
            secret_access_key: secret,
        }
    }

    #[test]
    fn the_secret_is_sealed_and_needs_the_server_key() {
        let app = test_app_config("/nowhere");
        let saved = prepare(&app, false, &input("id", "very-secret"), None).unwrap();
        assert!(!serde_json::to_string(&saved)
            .unwrap()
            .contains("very-secret"));
        assert_eq!(saved.region, "us-east-1");
        assert_eq!(saved.prefix.as_deref(), Some("a/b"));
        assert_eq!(open(&app, &saved.secret).unwrap(), "very-secret");

        let mut other = app.clone();
        other.secret_key = "something else".into();
        assert!(open(&other, &saved.secret).is_err());
        other.secret_key = String::new();
        assert!(open(&other, &saved.secret).is_err());
        assert!(seal(&other, "x").is_err());
    }

    #[test]
    fn a_blank_secret_is_kept_only_for_the_same_key_id() {
        let app = test_app_config("/nowhere");
        let saved = prepare(&app, false, &input("id", "very-secret"), None).unwrap();
        let kept = prepare(&app, false, &input("id", ""), Some(&saved)).unwrap();
        assert_eq!(open(&app, &kept.secret).unwrap(), "very-secret");
        assert!(prepare(&app, false, &input("other", ""), Some(&saved)).is_err());
        assert!(prepare(&app, false, &input("id", ""), None).is_err());
    }

    #[test]
    fn input_is_checked() {
        let app = test_app_config("/nowhere");
        let with = |change: fn(&mut BucketInput<'static>), allow_http| {
            let mut i = input("id", "secret");
            change(&mut i);
            prepare(&app, allow_http, &i, None).map(|_| ())
        };
        assert!(with(|_| {}, false).is_ok());
        assert!(with(|i| i.bucket = "", false).is_err());
        assert!(with(|i| i.bucket = "a/b", false).is_err());
        assert!(with(|i| i.region = "x/.example.test", false).is_err());
        assert!(with(|i| i.prefix = "a/../b", false).is_err());
        assert!(with(|i| i.access_key_id = "a b", false).is_err());
        assert!(with(|i| i.secret_access_key = "a\nb", false).is_err());
        assert!(with(|i| i.endpoint = "https://user@example.test", false).is_err());
        assert!(with(|i| i.endpoint = "http://minio:9000", false).is_err());
        assert!(with(|i| i.endpoint = "http://minio:9000", true).is_ok());
    }
}
