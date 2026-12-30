//! Settings an administrator can change while the server runs.
//!
//! Each one is a row in `server_config` under `setting.<name>`. Until a row
//! exists, the value from the environment applies. Nothing is cached: code
//! that enforces a setting asks [`effective`] when it needs it, so a change
//! applies to the next request.
//!
//! Values are stored as bytes, so a setting that has to be kept encrypted can
//! use [`read`] and [`write`] with its own sealing.

use crate::config::{parse_size, AppConfig};
use crate::db::DbPool;
use crate::errors::AppError;

pub const REGISTRATION_ENABLED: &str = "setting.registration_enabled";
pub const DEFAULT_QUOTA: &str = "setting.default_quota_bytes";
pub const MAX_UPLOAD: &str = "setting.max_upload_bytes";

/// Smallest and largest size accepted for the default quota and the upload
/// limit.
pub const MIN_SIZE: u64 = 1024 * 1024;
pub const MAX_SIZE: u64 = 1 << 50;

/// The stored value of `key`, if it was ever set.
pub async fn read(pool: &DbPool, key: &str) -> Result<Option<Vec<u8>>, AppError> {
    let value = sqlx::query_scalar("SELECT value FROM server_config WHERE key = ?")
        .bind(key)
        .fetch_optional(pool)
        .await?;
    Ok(value)
}

/// Store `value` under `key`, replacing what was there.
pub async fn write(pool: &DbPool, key: &str, value: &[u8]) -> Result<(), AppError> {
    sqlx::query(
        "INSERT INTO server_config (key, value) VALUES (?, ?)
         ON CONFLICT(key) DO UPDATE SET value = excluded.value",
    )
    .bind(key)
    .bind(value)
    .execute(pool)
    .await?;
    Ok(())
}

/// Forget a stored value, so the environment's applies again.
pub async fn remove(pool: &DbPool, key: &str) -> Result<(), AppError> {
    sqlx::query("DELETE FROM server_config WHERE key = ?")
        .bind(key)
        .execute(pool)
        .await?;
    Ok(())
}

/// A stored setting parsed as `T`. A value that doesn't parse is an error:
/// falling back to the environment could, say, reopen sign-ups.
async fn stored<T: std::str::FromStr>(pool: &DbPool, key: &str) -> Result<Option<T>, AppError> {
    let Some(bytes) = read(pool, key).await? else {
        return Ok(None);
    };
    std::str::from_utf8(&bytes)
        .ok()
        .and_then(|s| s.parse().ok())
        .map(Some)
        .ok_or_else(|| AppError::Internal(format!("Stored setting {key} can't be read")))
}

/// Which settings have a stored value.
#[derive(Debug, Clone, Copy, Default)]
pub struct Overrides {
    pub registration_enabled: Option<bool>,
    pub default_quota_bytes: Option<u64>,
    pub max_upload_bytes: Option<u64>,
}

pub async fn overrides(pool: &DbPool) -> Result<Overrides, AppError> {
    Ok(Overrides {
        registration_enabled: stored(pool, REGISTRATION_ENABLED).await?,
        default_quota_bytes: stored(pool, DEFAULT_QUOTA).await?,
        max_upload_bytes: stored(pool, MAX_UPLOAD).await?,
    })
}

/// `config` with the stored settings applied over it.
pub async fn effective(pool: &DbPool, config: &AppConfig) -> Result<AppConfig, AppError> {
    let set = overrides(pool).await?;
    let mut config = config.clone();
    if let Some(v) = set.registration_enabled {
        config.registration_enabled = v;
    }
    if let Some(v) = set.default_quota_bytes {
        config.default_quota_bytes = v;
    }
    if let Some(v) = set.max_upload_bytes {
        config.max_upload_bytes = v;
    }
    Ok(config)
}

/// A size typed into a settings form ("10 GB", "500 MB"), if it's in range.
pub fn valid_size(text: &str) -> Option<u64> {
    parse_size(text).filter(|b| (MIN_SIZE..=MAX_SIZE).contains(b))
}

/// `bytes` in the largest unit that holds it exactly, so that saving a form
/// without editing it keeps the same value.
pub fn exact_size(bytes: u64) -> String {
    const UNITS: [(&str, u64); 4] = [
        ("TB", 1 << 40),
        ("GB", 1 << 30),
        ("MB", 1 << 20),
        ("KB", 1 << 10),
    ];
    UNITS
        .iter()
        .find(|(_, size)| bytes >= *size && bytes.is_multiple_of(*size))
        .map(|(unit, size)| format!("{} {unit}", bytes / size))
        .unwrap_or_else(|| bytes.to_string())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sizes_are_range_checked() {
        assert_eq!(valid_size("10 GB"), Some(10 << 30));
        assert_eq!(valid_size("1 MB"), Some(MIN_SIZE));
        for bad in [
            "",
            "0",
            "-1 GB",
            "12 parsecs",
            "1023 KB",
            "2000000 TB",
            "NaN",
        ] {
            assert_eq!(valid_size(bad), None, "{bad}");
        }
    }

    #[test]
    fn exact_sizes_round_trip() {
        for bytes in [MIN_SIZE, 1_500_000, 5 << 30, (5 << 30) + 1, 3 << 40] {
            assert_eq!(parse_size(&exact_size(bytes)), Some(bytes));
        }
        assert_eq!(exact_size(1536 << 20), "1536 MB");
    }
}
