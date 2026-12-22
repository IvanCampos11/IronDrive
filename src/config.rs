use std::env;
use std::fs;
use std::path::Path;

/// Application configuration loaded from environment variables.
#[derive(Clone)]
#[allow(dead_code)]
pub struct AppConfig {
    pub secret_key: String,
    pub data_dir: String,
    pub db_dir: String,
    pub default_quota_bytes: u64,
    pub max_upload_bytes: u64,
    pub session_expiry_hours: u64,
    pub chunk_size_bytes: u64,
    pub chunk_upload_expiry_hours: u64,
    pub max_parallel_chunks: u32,
    pub integrity_scan_enabled: bool,
    pub integrity_scan_interval_hours: u64,
    /// Allow self-service registration. The very first account can always
    /// register (it becomes the admin), regardless of this setting.
    pub registration_enabled: bool,
    /// Mark session/CSRF cookies `Secure`. Enable when served over HTTPS.
    pub secure_cookies: bool,
    /// Days a deleted item stays in the trash before it's removed for good.
    /// 0 keeps items until someone empties the trash.
    pub trash_retention_days: u64,
}

/// Hand-written so `{:?}` (e.g. in logs or panics) never prints the secret.
impl std::fmt::Debug for AppConfig {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("AppConfig")
            .field("secret_key", &"<redacted>")
            .field("data_dir", &self.data_dir)
            .field("db_dir", &self.db_dir)
            .field("default_quota_bytes", &self.default_quota_bytes)
            .field("max_upload_bytes", &self.max_upload_bytes)
            .field("session_expiry_hours", &self.session_expiry_hours)
            .field("chunk_size_bytes", &self.chunk_size_bytes)
            .field("chunk_upload_expiry_hours", &self.chunk_upload_expiry_hours)
            .field("max_parallel_chunks", &self.max_parallel_chunks)
            .field("integrity_scan_enabled", &self.integrity_scan_enabled)
            .field(
                "integrity_scan_interval_hours",
                &self.integrity_scan_interval_hours,
            )
            .field("registration_enabled", &self.registration_enabled)
            .field("secure_cookies", &self.secure_cookies)
            .field("trash_retention_days", &self.trash_retention_days)
            .finish()
    }
}

const PLACEHOLDER_KEY: &str = "CHANGE-ME-generate-a-random-256-bit-key-here";
const SECRET_KEY_FILENAME: &str = ".secret_key";

#[allow(dead_code)]
impl AppConfig {
    /// Load configuration from environment variables.
    pub fn from_env() -> Self {
        let data_dir = env_or("IRONDRIVE_DATA_DIR", "./data");
        Self::from_env_with_key(resolve_secret_key(&data_dir))
    }

    /// Like [`from_env`](Self::from_env), but never generates or writes a
    /// secret key: for command-line tools that must not change the data
    /// directory. `secret_key` is empty when none is configured.
    pub fn from_env_without_generating() -> Self {
        let data_dir = env_or("IRONDRIVE_DATA_DIR", "./data");
        Self::from_env_with_key(existing_secret_key(&data_dir).unwrap_or_default())
    }

    fn from_env_with_key(secret_key: String) -> Self {
        let data_dir = env_or("IRONDRIVE_DATA_DIR", "./data");
        let db_dir = env_or("IRONDRIVE_DB_DIR", "./db");

        Self {
            secret_key,
            data_dir,
            db_dir,
            default_quota_bytes: env_size("IRONDRIVE_DEFAULT_QUOTA", 5_368_709_120),
            max_upload_bytes: env_size("IRONDRIVE_MAX_UPLOAD", 5_368_709_120),
            session_expiry_hours: env_parse("IRONDRIVE_SESSION_EXPIRY_HOURS", 168),
            chunk_size_bytes: env_size("IRONDRIVE_CHUNK_SIZE", 8_388_608),
            chunk_upload_expiry_hours: env_parse("IRONDRIVE_CHUNK_UPLOAD_EXPIRY_HOURS", 24),
            max_parallel_chunks: env_parse("IRONDRIVE_MAX_PARALLEL_CHUNKS", 4),
            integrity_scan_enabled: env_parse("IRONDRIVE_INTEGRITY_SCAN_ENABLED", true),
            integrity_scan_interval_hours: env_parse(
                "IRONDRIVE_INTEGRITY_SCAN_INTERVAL_HOURS",
                168,
            ),
            registration_enabled: env_parse("IRONDRIVE_REGISTRATION_ENABLED", true),
            secure_cookies: env_parse("IRONDRIVE_SECURE_COOKIES", false),
            trash_retention_days: env_parse("IRONDRIVE_TRASH_RETENTION_DAYS", 30),
        }
    }

    pub fn libraries_dir(&self) -> String {
        format!("{}/libraries", self.data_dir)
    }

    pub fn spaces_dir(&self) -> String {
        format!("{}/spaces", self.data_dir)
    }

    pub fn chunks_dir(&self) -> String {
        format!("{}/.chunks", self.data_dir)
    }

    pub fn db_url(&self) -> String {
        format!("sqlite:{}/irondrive.db?mode=rwc", self.db_dir)
    }

    /// Largest body accepted by the single-request upload endpoints. Those
    /// buffer the file in memory, so they're capped well below
    /// `max_upload_bytes`; anything bigger must use chunked upload.
    pub fn direct_upload_limit(&self) -> u64 {
        const DIRECT_UPLOAD_CAP: u64 = 50 * 1024 * 1024;
        self.max_upload_bytes.min(DIRECT_UPLOAD_CAP)
    }

    /// Derive a 32-byte subkey for one purpose from `IRONDRIVE_SECRET_KEY`
    /// (HKDF-SHA256). Each purpose gets an independent key, so e.g. a leaked
    /// cookie secret reveals nothing about the master-key wrapping key.
    pub fn derive_subkey(&self, purpose: &str) -> [u8; 32] {
        let hk = hkdf::Hkdf::<sha2::Sha256>::new(Some(b"irondrive-v1"), self.secret_key.as_bytes());
        let mut out = [0u8; 32];
        hk.expand(purpose.as_bytes(), &mut out)
            .expect("32 bytes is a valid HKDF-SHA256 output length");
        out
    }

    /// HMAC key for signing chunked-download tokens.
    pub fn download_token_key(&self) -> [u8; 32] {
        self.derive_subkey("download-token-hmac")
    }

    /// Rocket `secret_key` (private cookies, flash messages), base64-encoded.
    pub fn rocket_secret_key(&self) -> String {
        use base64::Engine;
        base64::engine::general_purpose::STANDARD.encode(self.derive_subkey("rocket-cookie-secret"))
    }
}

/// Resolve the secret key: env var → file on disk → auto-generate.
fn resolve_secret_key(data_dir: &str) -> String {
    if let Ok(key) = env::var("IRONDRIVE_SECRET_KEY") {
        let trimmed = key.trim().to_string();
        if !trimmed.is_empty() && trimmed != PLACEHOLDER_KEY {
            tracing::info!("Using secret key from IRONDRIVE_SECRET_KEY environment variable");
            return trimmed;
        }
        tracing::warn!("IRONDRIVE_SECRET_KEY is set to the placeholder value — ignoring it");
    }

    let key_path = Path::new(data_dir).join(SECRET_KEY_FILENAME);
    match read_secret_key_file(&key_path) {
        Ok(Some(key)) => {
            tracing::info!(path = %key_path.display(), "Loaded secret key from file");
            return key;
        }
        Ok(None) => {}
        Err(message) => panic!("{message}"),
    }

    let key = generate_secret_key();
    persist_secret_key(data_dir, &key_path, &key);

    tracing::warn!("==========================================================");
    tracing::warn!("  AUTO-GENERATED a new IRONDRIVE_SECRET_KEY.");
    tracing::warn!("  Saved to: {}", key_path.display());
    tracing::warn!("");
    tracing::warn!("  *** BACK UP THIS FILE! ***");
    tracing::warn!("  If you lose it, ALL server-encrypted data becomes");
    tracing::warn!("  permanently inaccessible.");
    tracing::warn!("");
    tracing::warn!("  To use your own key instead, set the");
    tracing::warn!("  IRONDRIVE_SECRET_KEY environment variable.");
    tracing::warn!("==========================================================");

    key
}

/// The configured secret key (env var, then `<data_dir>/.secret_key`), if any.
fn existing_secret_key(data_dir: &str) -> Option<String> {
    if let Ok(key) = env::var("IRONDRIVE_SECRET_KEY") {
        let trimmed = key.trim();
        if !trimmed.is_empty() && trimmed != PLACEHOLDER_KEY {
            return Some(trimmed.to_string());
        }
    }
    fs::read_to_string(Path::new(data_dir).join(SECRET_KEY_FILENAME))
        .ok()
        .map(|contents| contents.trim().to_string())
        .filter(|key| !key.is_empty())
}

/// Generate a random 32-byte key, returned as base64.
fn generate_secret_key() -> String {
    use base64::Engine;
    let bytes: [u8; 32] = crate::utils::rng::random_array();
    base64::engine::general_purpose::STANDARD.encode(bytes)
}

/// The key stored at `key_path`, or `None` if there is no file. An empty or
/// unreadable file is an error, never a reason to make a new key: anything
/// encrypted with the old one would become unreadable.
fn read_secret_key_file(key_path: &Path) -> Result<Option<String>, String> {
    match fs::read_to_string(key_path) {
        Ok(contents) if contents.trim().is_empty() => Err(format!(
            "Secret key file '{}' is empty. Restore it from your backup or set \
             IRONDRIVE_SECRET_KEY. A new key would make existing encrypted data unreadable, so \
             IronDrive won't create one over it; delete the file only on a new installation \
             with no data.",
            key_path.display()
        )),
        Ok(contents) => Ok(Some(contents.trim().to_string())),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(None),
        Err(e) => Err(format!(
            "Cannot read secret key file '{}': {e}. Fix its permissions or set \
             IRONDRIVE_SECRET_KEY.",
            key_path.display()
        )),
    }
}

/// Write the secret key to `{data_dir}/.secret_key`. Panics on failure.
fn persist_secret_key(data_dir: &str, key_path: &Path, key: &str) {
    fs::create_dir_all(data_dir)
        .unwrap_or_else(|e| panic!("Failed to create data directory '{}': {}", data_dir, e));
    write_secret_key_file(key_path, key).unwrap_or_else(|e| {
        panic!(
            "Failed to write secret key to '{}': {}",
            key_path.display(),
            e
        )
    });
}

/// Write a new key file so that it is never readable by others, survives a
/// power cut (written to a private temp file, synced, renamed, folder synced)
/// and never replaces an existing key.
fn write_secret_key_file(key_path: &Path, key: &str) -> std::io::Result<()> {
    use std::io::Write;

    if key_path.exists() {
        return Err(std::io::Error::new(
            std::io::ErrorKind::AlreadyExists,
            "a secret key file already exists",
        ));
    }
    let mut tmp_name = key_path.as_os_str().to_owned();
    tmp_name.push(".tmp");
    let tmp = std::path::PathBuf::from(tmp_name);
    let _ = fs::remove_file(&tmp);

    let mut options = fs::OpenOptions::new();
    options.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.mode(0o600);
    }
    let written = options.open(&tmp).and_then(|mut file| {
        file.write_all(format!("{key}\n").as_bytes())?;
        file.sync_all()
    });
    let renamed = written.and_then(|()| fs::rename(&tmp, key_path));
    if renamed.is_err() {
        let _ = fs::remove_file(&tmp);
    }
    renamed?;
    if let Some(dir) = key_path.parent() {
        if let Ok(dir) = fs::File::open(dir) {
            let _ = dir.sync_all();
        }
    }
    Ok(())
}

/// Read an env var or return a default.
fn env_or(key: &str, default: &str) -> String {
    env::var(key).unwrap_or_else(|_| default.to_string())
}

/// Read an env var, parse it to `T`, or return a default. Panics on bad input.
fn env_parse<T>(key: &str, default: T) -> T
where
    T: std::str::FromStr,
    T::Err: std::fmt::Display,
{
    match env::var(key) {
        Ok(val) => val
            .parse()
            .unwrap_or_else(|e| panic!("{key} is set but could not be parsed: {e}")),
        Err(_) => default,
    }
}

/// Read an env var as a human-friendly size string (e.g. `"5 GB"`) and return
/// bytes. All units use 1024-based multipliers. Panics on bad input.
fn env_size(key: &str, default: u64) -> u64 {
    match env::var(key) {
        Ok(val) => {
            parse_size(&val).unwrap_or_else(|| panic!("{key}={val} — could not parse as a size"))
        }
        Err(_) => default,
    }
}

/// Parse a human-readable size string into bytes. Returns `None` on invalid input.
pub fn parse_size(s: &str) -> Option<u64> {
    let s = s.trim();

    if let Ok(n) = s.parse::<u64>() {
        return Some(n);
    }

    let pos = s
        .find(|c: char| !c.is_ascii_digit() && c != '.')
        .unwrap_or(s.len());

    let num_str = s[..pos].trim();
    let unit_str = s[pos..].trim();

    let num: f64 = num_str.parse().ok()?;
    if num < 0.0 {
        return None;
    }

    let multiplier: u64 = match unit_str.to_ascii_lowercase().as_str() {
        "" | "b" => 1,
        "kb" | "kib" | "k" => 1024,
        "mb" | "mib" | "m" => 1024 * 1024,
        "gb" | "gib" | "g" => 1024 * 1024 * 1024,
        "tb" | "tib" | "t" => 1024 * 1024 * 1024 * 1024,
        _ => return None,
    };

    Some((num * multiplier as f64) as u64)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_missing_key_file_means_none() {
        let tmp = tempfile::tempdir().unwrap();
        let path = tmp.path().join(SECRET_KEY_FILENAME);
        assert_eq!(read_secret_key_file(&path), Ok(None));
    }

    #[test]
    fn an_empty_key_file_is_an_error_not_a_new_key() {
        let tmp = tempfile::tempdir().unwrap();
        let path = tmp.path().join(SECRET_KEY_FILENAME);
        for contents in ["", "\n", "   \n"] {
            fs::write(&path, contents).unwrap();
            let err = read_secret_key_file(&path).unwrap_err();
            assert!(err.contains("is empty"), "{err}");
        }
        fs::write(&path, " abc= \n").unwrap();
        assert_eq!(read_secret_key_file(&path), Ok(Some("abc=".to_string())));
    }

    #[test]
    fn a_new_key_file_is_private_and_never_replaces_one() {
        let tmp = tempfile::tempdir().unwrap();
        let path = tmp.path().join(SECRET_KEY_FILENAME);
        write_secret_key_file(&path, "first").unwrap();
        assert_eq!(fs::read_to_string(&path).unwrap(), "first\n");
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = fs::metadata(&path).unwrap().permissions().mode();
            assert_eq!(mode & 0o777, 0o600);
        }

        let err = write_secret_key_file(&path, "second").unwrap_err();
        assert_eq!(err.kind(), std::io::ErrorKind::AlreadyExists);
        assert_eq!(fs::read_to_string(&path).unwrap(), "first\n");
        let names: Vec<_> = fs::read_dir(tmp.path())
            .unwrap()
            .map(|e| e.unwrap().file_name())
            .collect();
        assert_eq!(names.len(), 1, "no temp file left: {names:?}");
    }

    /// Subkeys must not change across dependency upgrades: they sign
    /// download tokens and Rocket's private cookies.
    #[test]
    fn kat_derive_subkey() {
        let config = AppConfig {
            secret_key: "test-secret-key".into(),
            data_dir: String::new(),
            db_dir: String::new(),
            default_quota_bytes: 0,
            max_upload_bytes: 0,
            session_expiry_hours: 0,
            chunk_size_bytes: 0,
            chunk_upload_expiry_hours: 0,
            max_parallel_chunks: 0,
            integrity_scan_enabled: false,
            integrity_scan_interval_hours: 0,
            registration_enabled: false,
            secure_cookies: false,
            trash_retention_days: 0,
        };
        assert_eq!(
            hex::encode(config.download_token_key()),
            "be872f7567ac2354845bae2db8a244eabb663092e4acc932efdd7bf4b1fee422"
        );
        assert_eq!(
            hex::encode(config.derive_subkey("rocket-cookie-secret")),
            "2acc5c3314f50dfe97e3a0487246be1c4ba7de49d7980d25f1ac005d492e0b2e"
        );
    }

    #[test]
    fn parse_size_plain_bytes() {
        assert_eq!(parse_size("8388608"), Some(8_388_608));
        assert_eq!(parse_size("0"), Some(0));
    }

    #[test]
    fn parse_size_with_units() {
        assert_eq!(parse_size("5 GB"), Some(5 * 1024 * 1024 * 1024));
        assert_eq!(parse_size("5GB"), Some(5 * 1024 * 1024 * 1024));
        assert_eq!(parse_size("5 GiB"), Some(5 * 1024 * 1024 * 1024));
        assert_eq!(parse_size("8 MiB"), Some(8 * 1024 * 1024));
        assert_eq!(parse_size("8MiB"), Some(8 * 1024 * 1024));
        assert_eq!(parse_size("8 MB"), Some(8 * 1024 * 1024));
        assert_eq!(parse_size("512 KB"), Some(512 * 1024));
        assert_eq!(parse_size("1 TB"), Some(1024 * 1024 * 1024 * 1024));
    }

    #[test]
    fn parse_size_case_insensitive() {
        assert_eq!(parse_size("5 gb"), Some(5 * 1024 * 1024 * 1024));
        assert_eq!(parse_size("5 Gb"), Some(5 * 1024 * 1024 * 1024));
        assert_eq!(parse_size("8 mib"), Some(8 * 1024 * 1024));
    }

    #[test]
    fn parse_size_fractional() {
        assert_eq!(
            parse_size("1.5 GB"),
            Some((1.5 * 1024.0 * 1024.0 * 1024.0) as u64)
        );
        assert_eq!(parse_size("0.5 MB"), Some((0.5 * 1024.0 * 1024.0) as u64));
    }

    #[test]
    fn parse_size_invalid() {
        assert_eq!(parse_size(""), None);
        assert_eq!(parse_size("abc"), None);
        assert_eq!(parse_size("5 XB"), None);
    }
}
