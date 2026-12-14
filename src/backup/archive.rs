//! Encrypted backup archives.
//!
//! A backup archive is one database snapshot, encrypted with a random
//! per-archive key. That key is wrapped by a key-encryption key (KEK) taken
//! from one of two places:
//!
//! - `IRONDRIVE_BACKUP_PASSPHRASE`, through Argon2id (same parameters as
//!   account passwords). Restoring then needs only the passphrase.
//! - Otherwise a subkey of `IRONDRIVE_SECRET_KEY` (HKDF, purpose
//!   `backup-archive-v1`). Restoring needs the secret key, which a restore
//!   needs anyway to open the master key.
//!
//! Layout:
//!
//! ```text
//! [magic "IDBK" 4B] [version 1B] [kek source 1B] [salt len 1B] [salt]
//! [wrapped archive key 60B] [stream nonce 7B]
//! per segment: [len 4B LE] [ciphertext + tag]
//! ```
//!
//! The payload is STREAM-BE32 over AES-256-GCM in 1 MiB segments, with the
//! whole header as associated data, so a modified header, a reordered or
//! dropped segment and a truncated file all fail to decrypt.

use std::fs::File;
use std::io::{BufReader, BufWriter, Read, Write};
use std::path::Path;

use aes_gcm::aead::generic_array::GenericArray;
use aes_gcm::aead::stream::{DecryptorBE32, EncryptorBE32};
use aes_gcm::{Aes256Gcm, Key};
use rand::rngs::OsRng;
use rand::RngCore;
use zeroize::Zeroizing;

use crate::config::AppConfig;
use crate::services::crypto_service::{aes_gcm_unwrap, aes_gcm_wrap};
use crate::services::key_crypto;

const MAGIC: &[u8; 4] = b"IDBK";
const VERSION: u8 = 1;
const SOURCE_SECRET_KEY: u8 = 1;
const SOURCE_PASSPHRASE: u8 = 2;
const KEY_LEN: usize = 32;
const WRAPPED_LEN: usize = 12 + KEY_LEN + 16;
const STREAM_NONCE_LEN: usize = 7;
const SEGMENT: usize = 1024 * 1024;
const TAG_LEN: usize = 16;
/// HKDF purpose for the secret-key-derived KEK.
const SECRET_PURPOSE: &str = "backup-archive-v1";

/// Keys available for encrypting or decrypting archives.
pub struct ArchiveKeys {
    secret: Option<Zeroizing<[u8; KEY_LEN]>>,
    passphrase: Option<Zeroizing<String>>,
}

impl ArchiveKeys {
    /// The secret key from `config` (if one is set) and an optional backup
    /// passphrase. New archives use the passphrase when there is one.
    pub fn new(config: &AppConfig, passphrase: Option<&str>) -> Self {
        let secret = (!config.secret_key.trim().is_empty())
            .then(|| Zeroizing::new(config.derive_subkey(SECRET_PURPOSE)));
        let passphrase = passphrase
            .filter(|p| !p.is_empty())
            .map(|p| Zeroizing::new(p.to_owned()));
        Self { secret, passphrase }
    }

    /// Human-readable name of what new archives are encrypted with.
    pub fn describe(&self) -> &'static str {
        if self.passphrase.is_some() {
            "IRONDRIVE_BACKUP_PASSPHRASE"
        } else {
            "IRONDRIVE_SECRET_KEY"
        }
    }
}

/// Why an archive couldn't be written or read.
#[derive(Debug, thiserror::Error)]
pub enum ArchiveError {
    #[error("{0}")]
    Io(#[from] std::io::Error),
    #[error("not an IronDrive backup archive")]
    NotAnArchive,
    #[error("unsupported archive version {0}")]
    UnsupportedVersion(u8),
    #[error("{0}")]
    MissingKey(&'static str),
    #[error("wrong key: {0} does not open this archive")]
    WrongKey(&'static str),
    #[error("the archive is damaged or was modified")]
    Damaged,
    #[error("{0}")]
    Crypto(String),
}

/// Encrypt the file at `src` into a new archive at `dest`.
pub fn encrypt_file(src: &Path, dest: &Path, keys: &ArchiveKeys) -> Result<(), ArchiveError> {
    let mut input = BufReader::new(File::open(src)?);
    let mut out = BufWriter::new(create_private(dest)?);

    let (source, salt, kek) = if let Some(pass) = &keys.passphrase {
        let salt = key_crypto::new_salt();
        let kek = key_crypto::derive_password_key(pass, &salt)
            .map_err(|e| ArchiveError::Crypto(e.to_string()))?;
        (SOURCE_PASSPHRASE, salt, kek)
    } else if let Some(secret) = &keys.secret {
        (SOURCE_SECRET_KEY, Vec::new(), secret.clone())
    } else {
        return Err(ArchiveError::MissingKey(
            "no IRONDRIVE_SECRET_KEY or IRONDRIVE_BACKUP_PASSPHRASE to encrypt with",
        ));
    };

    let mut archive_key = Zeroizing::new([0u8; KEY_LEN]);
    OsRng.fill_bytes(archive_key.as_mut());
    let wrapped =
        aes_gcm_wrap(&kek, &archive_key).map_err(|e| ArchiveError::Crypto(e.to_string()))?;
    let mut nonce = [0u8; STREAM_NONCE_LEN];
    OsRng.fill_bytes(&mut nonce);

    let mut header = Vec::with_capacity(7 + salt.len() + WRAPPED_LEN + STREAM_NONCE_LEN);
    header.extend_from_slice(MAGIC);
    header.push(VERSION);
    header.push(source);
    header.push(salt.len() as u8);
    header.extend_from_slice(&salt);
    header.extend_from_slice(&wrapped);
    header.extend_from_slice(&nonce);
    out.write_all(&header)?;

    let key = Key::<Aes256Gcm>::from_slice(archive_key.as_ref());
    let mut encryptor = EncryptorBE32::<Aes256Gcm>::new(key, GenericArray::from_slice(&nonce));

    // Read one segment ahead so the final one can be marked as last.
    let mut current = read_up_to(&mut input, SEGMENT)?;
    loop {
        let next = read_up_to(&mut input, SEGMENT)?;
        if next.is_empty() {
            encryptor
                .encrypt_last_in_place(header.as_slice(), &mut current)
                .map_err(|e| ArchiveError::Crypto(e.to_string()))?;
            write_segment(&mut out, &current)?;
            break;
        }
        encryptor
            .encrypt_next_in_place(header.as_slice(), &mut current)
            .map_err(|e| ArchiveError::Crypto(e.to_string()))?;
        write_segment(&mut out, &current)?;
        current = next;
    }

    let file = out.into_inner().map_err(|e| e.into_error())?;
    file.sync_all()?;
    Ok(())
}

/// Whether the file at `path` starts with the archive header, i.e. was
/// written by [`encrypt_file`] and holds no plain data.
pub fn is_encrypted_archive(path: &Path) -> std::io::Result<bool> {
    let mut start = Vec::with_capacity(MAGIC.len() + 1);
    File::open(path)?
        .take(MAGIC.len() as u64 + 1)
        .read_to_end(&mut start)?;
    Ok(start.len() == MAGIC.len() + 1 && start.starts_with(MAGIC) && start[4] == VERSION)
}

/// Decrypt the archive at `src` into a new file at `dest`. On any error the
/// partial output is removed.
pub fn decrypt_file(src: &Path, dest: &Path, keys: &ArchiveKeys) -> Result<(), ArchiveError> {
    let result = decrypt_inner(src, dest, keys);
    if result.is_err() {
        let _ = std::fs::remove_file(dest);
    }
    result
}

fn decrypt_inner(src: &Path, dest: &Path, keys: &ArchiveKeys) -> Result<(), ArchiveError> {
    let mut input = BufReader::new(File::open(src)?);

    let mut fixed = [0u8; 7];
    read_exact_or(&mut input, &mut fixed, ArchiveError::NotAnArchive)?;
    if &fixed[..4] != MAGIC {
        return Err(ArchiveError::NotAnArchive);
    }
    if fixed[4] != VERSION {
        return Err(ArchiveError::UnsupportedVersion(fixed[4]));
    }
    let source = fixed[5];
    // The salt is stored in the archive header (random per archive).
    let salt_len = usize::from(fixed[6]);
    let mut salt = Vec::with_capacity(salt_len);
    (&mut input).take(salt_len as u64).read_to_end(&mut salt)?;
    if salt.len() != salt_len {
        return Err(ArchiveError::Damaged);
    }
    let mut wrapped = [0u8; WRAPPED_LEN];
    read_exact_or(&mut input, &mut wrapped, ArchiveError::Damaged)?;
    let mut nonce = [0u8; STREAM_NONCE_LEN];
    read_exact_or(&mut input, &mut nonce, ArchiveError::Damaged)?;

    let mut header = fixed.to_vec();
    header.extend_from_slice(&salt);
    header.extend_from_slice(&wrapped);
    header.extend_from_slice(&nonce);

    let (kek, name) = match source {
        SOURCE_PASSPHRASE => {
            let pass = keys.passphrase.as_ref().ok_or(ArchiveError::MissingKey(
                "this archive was encrypted with a backup passphrase: set IRONDRIVE_BACKUP_PASSPHRASE",
            ))?;
            let kek = key_crypto::derive_password_key(pass, &salt)
                .map_err(|e| ArchiveError::Crypto(e.to_string()))?;
            (kek, "IRONDRIVE_BACKUP_PASSPHRASE")
        }
        SOURCE_SECRET_KEY => {
            let secret = keys.secret.as_ref().ok_or(ArchiveError::MissingKey(
                "this archive was encrypted with the server secret key: set IRONDRIVE_SECRET_KEY",
            ))?;
            (secret.clone(), "IRONDRIVE_SECRET_KEY")
        }
        _ => return Err(ArchiveError::Damaged),
    };
    let archive_key =
        Zeroizing::new(aes_gcm_unwrap(&kek, &wrapped).map_err(|_| ArchiveError::WrongKey(name))?);

    let key = Key::<Aes256Gcm>::from_slice(archive_key.as_ref());
    let mut decryptor = DecryptorBE32::<Aes256Gcm>::new(key, GenericArray::from_slice(&nonce));
    let mut out = BufWriter::new(create_private(dest)?);

    let mut current = read_segment(&mut input)?.ok_or(ArchiveError::Damaged)?;
    loop {
        match read_segment(&mut input)? {
            None => {
                decryptor
                    .decrypt_last_in_place(header.as_slice(), &mut current)
                    .map_err(|_| ArchiveError::Damaged)?;
                out.write_all(&current)?;
                break;
            }
            Some(next) => {
                decryptor
                    .decrypt_next_in_place(header.as_slice(), &mut current)
                    .map_err(|_| ArchiveError::Damaged)?;
                out.write_all(&current)?;
                current = next;
            }
        }
    }

    let file = out.into_inner().map_err(|e| e.into_error())?;
    file.sync_all()?;
    Ok(())
}

/// Create a new file readable only by its owner. Fails if it exists.
fn create_private(path: &Path) -> std::io::Result<File> {
    let mut options = std::fs::OpenOptions::new();
    options.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.mode(0o600);
    }
    options.open(path)
}

fn read_up_to(input: &mut impl Read, limit: usize) -> std::io::Result<Vec<u8>> {
    let mut buf = Vec::with_capacity(limit + TAG_LEN);
    input.take(limit as u64).read_to_end(&mut buf)?;
    Ok(buf)
}

fn write_segment(out: &mut impl Write, segment: &[u8]) -> std::io::Result<()> {
    out.write_all(&(segment.len() as u32).to_le_bytes())?;
    out.write_all(segment)
}

/// Next segment, or `None` at a clean end of file.
fn read_segment(input: &mut impl Read) -> Result<Option<Vec<u8>>, ArchiveError> {
    let mut len = [0u8; 4];
    let mut got = 0;
    while got < len.len() {
        let n = input.read(&mut len[got..])?;
        if n == 0 {
            return if got == 0 {
                Ok(None)
            } else {
                Err(ArchiveError::Damaged)
            };
        }
        got += n;
    }
    let len = u32::from_le_bytes(len) as usize;
    if !(TAG_LEN..=SEGMENT + TAG_LEN).contains(&len) {
        return Err(ArchiveError::Damaged);
    }
    let mut segment = vec![0u8; len];
    read_exact_or(input, &mut segment, ArchiveError::Damaged)?;
    Ok(Some(segment))
}

fn read_exact_or(
    input: &mut impl Read,
    buf: &mut [u8],
    on_eof: ArchiveError,
) -> Result<(), ArchiveError> {
    match input.read_exact(buf) {
        Ok(()) => Ok(()),
        Err(e) if e.kind() == std::io::ErrorKind::UnexpectedEof => Err(on_eof),
        Err(e) => Err(e.into()),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn config(secret: &str) -> AppConfig {
        let mut config = crate::backup::tests::test_app_config("/nonexistent");
        config.secret_key = secret.to_string();
        config
    }

    fn round_trip(len: usize, keys: &ArchiveKeys) -> Vec<u8> {
        let tmp = tempfile::tempdir().unwrap();
        let plain: Vec<u8> = (0..len).map(|i| (i * 31 % 251) as u8).collect();
        let src = tmp.path().join("in");
        std::fs::write(&src, &plain).unwrap();
        let enc = tmp.path().join("in.enc");
        encrypt_file(&src, &enc, keys).unwrap();
        let sealed = std::fs::read(&enc).unwrap();
        if len >= 64 {
            assert!(!sealed.windows(64).any(|w| w == &plain[..64]));
        }
        let out = tmp.path().join("out");
        decrypt_file(&enc, &out, keys).unwrap();
        let back = std::fs::read(&out).unwrap();
        assert_eq!(back, plain);
        back
    }

    #[test]
    fn round_trips_with_the_secret_key() {
        let keys = ArchiveKeys::new(&config("secret-one"), None);
        for len in [0, 1, SEGMENT - 1, SEGMENT, SEGMENT + 1, 2 * SEGMENT + 7] {
            round_trip(len, &keys);
        }
    }

    #[test]
    fn round_trips_with_a_passphrase() {
        let keys = ArchiveKeys::new(&config(""), Some("correct horse battery"));
        round_trip(3000, &keys);
    }

    fn encrypted(keys: &ArchiveKeys) -> (tempfile::TempDir, std::path::PathBuf) {
        let tmp = tempfile::tempdir().unwrap();
        let src = tmp.path().join("in");
        std::fs::write(&src, vec![7u8; SEGMENT + 100]).unwrap();
        let enc = tmp.path().join("in.enc");
        encrypt_file(&src, &enc, keys).unwrap();
        (tmp, enc)
    }

    #[test]
    fn wrong_or_missing_keys_are_refused() {
        let (tmp, enc) = encrypted(&ArchiveKeys::new(&config("secret-one"), None));
        let out = tmp.path().join("out");
        let other = ArchiveKeys::new(&config("secret-two"), None);
        assert!(matches!(
            decrypt_file(&enc, &out, &other),
            Err(ArchiveError::WrongKey(_))
        ));
        assert!(!out.exists());
        let pass_only = ArchiveKeys::new(&config(""), Some("pass"));
        assert!(matches!(
            decrypt_file(&enc, &out, &pass_only),
            Err(ArchiveError::MissingKey(_))
        ));

        let (tmp, enc) = encrypted(&ArchiveKeys::new(&config("s"), Some("right")));
        let out = tmp.path().join("out");
        let wrong = ArchiveKeys::new(&config("s"), Some("wrong"));
        assert!(matches!(
            decrypt_file(&enc, &out, &wrong),
            Err(ArchiveError::WrongKey(_))
        ));
    }

    #[test]
    fn tampering_and_truncation_are_detected() {
        let keys = ArchiveKeys::new(&config("secret-one"), None);
        let (tmp, enc) = encrypted(&keys);
        let original = std::fs::read(&enc).unwrap();
        let out = tmp.path().join("out");

        // Truncated: the last segment is missing.
        let first_len = u32::from_le_bytes(original[74..78].try_into().unwrap()) as usize;
        std::fs::write(&enc, &original[..78 + first_len]).unwrap();
        assert!(matches!(
            decrypt_file(&enc, &out, &keys),
            Err(ArchiveError::Damaged)
        ));
        assert!(!out.exists());

        // A flipped payload byte.
        let mut flipped = original.clone();
        let last = flipped.len() - 1;
        flipped[last] ^= 1;
        std::fs::write(&enc, &flipped).unwrap();
        assert!(matches!(
            decrypt_file(&enc, &out, &keys),
            Err(ArchiveError::Damaged)
        ));

        // A modified header (the stream nonce).
        let mut header = original.clone();
        header[70] ^= 1;
        std::fs::write(&enc, &header).unwrap();
        assert!(decrypt_file(&enc, &out, &keys).is_err());

        std::fs::write(&enc, b"SQLite format 3\0").unwrap();
        assert!(matches!(
            decrypt_file(&enc, &out, &keys),
            Err(ArchiveError::NotAnArchive)
        ));
    }
}
