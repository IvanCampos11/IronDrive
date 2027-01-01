//! What a set holds. Stored as JSON, encrypted like a database archive.
//! Paths are relative to the data folder and use `/`.

use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};

pub const FORMAT: u32 = 1;

#[derive(Debug, Serialize, Deserialize)]
pub struct Manifest {
    pub format: u32,
    pub instance_id: String,
    pub writer_id: String,
    /// Goes up with every set made by this installation.
    pub counter: u64,
    pub created_at: DateTime<Utc>,
    /// `db.enc` of the same set.
    pub database: Object,
    /// Folders, so that empty ones come back.
    pub folders: Vec<String>,
    /// Files stored as `objects/<aa>/<sha256>`.
    pub files: Vec<FileEntry>,
    /// Small unencrypted files kept inside the manifest: folder metadata and
    /// the blob store's marker and keyring objects.
    pub inline: Vec<InlineFile>,
    /// Files that aren't in this set as they are now.
    pub skipped: Vec<Skipped>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct Object {
    pub sha256: String,
    pub size: u64,
}

#[derive(Debug, Serialize, Deserialize)]
pub struct FileEntry {
    pub path: String,
    #[serde(flatten)]
    pub object: Object,
}

#[derive(Debug, Serialize, Deserialize)]
pub struct InlineFile {
    pub path: String,
    /// Base64.
    pub data: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Skipped {
    pub path: String,
    pub reason: String,
    /// `files` lists an earlier, good copy under this path.
    pub kept_earlier_copy: bool,
}
