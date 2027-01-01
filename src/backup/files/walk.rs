//! Reading the source: listing a tree and hashing files.

use std::fs::{File, Metadata};
use std::io::{self, Read};
use std::path::{Path, PathBuf};

use sha2::{Digest, Sha256};

/// Folder metadata, the only unencrypted file in a library or space.
const META_FILENAME: &str = ".irondrive.meta";
/// Headers of the two server-side file formats.
const MAGICS: [&[u8]; 2] = [b"ID\x01", b"ID\x02"];
const MAGIC_LEN: usize = 3;
const TRAILER: usize = 32;

#[derive(Debug, Default)]
pub struct Tree {
    pub folders: Vec<String>,
    /// Path relative to the data folder, and where it is.
    pub files: Vec<(String, PathBuf)>,
    pub metadata: Vec<(String, PathBuf)>,
    /// Entries that can't go into a backup, with why.
    pub unsupported: Vec<(String, &'static str)>,
}

/// List `<data_dir>/<top>`. Symlinks aren't followed, except for a library or
/// space folder itself, which may live on another disk. Unfinished writes are
/// left out. A folder or file that disappears while listing was renamed or
/// deleted and is skipped; any other error fails.
pub fn list(data_dir: &Path, top: &str, tree: &mut Tree) -> io::Result<()> {
    let root = data_dir.join(top);
    if !root.try_exists()? {
        return Ok(());
    }
    tree.folders.push(top.to_string());
    walk(&root, top, 0, tree)
}

fn gone<T>(result: io::Result<T>) -> io::Result<Option<T>> {
    match result {
        Ok(value) => Ok(Some(value)),
        Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(None),
        Err(e) => Err(e),
    }
}

fn walk(dir: &Path, relative: &str, depth: usize, tree: &mut Tree) -> io::Result<()> {
    let Some(entries) = gone(std::fs::read_dir(dir))? else {
        return Ok(());
    };
    for entry in entries {
        let entry = entry?;
        let path = entry.path();
        let os_name = entry.file_name();
        let Some(name) = os_name.to_str() else {
            let shown = format!("{relative}/{}", os_name.to_string_lossy());
            tree.unsupported.push((shown, "its name isn't valid UTF-8"));
            continue;
        };
        let child = format!("{relative}/{name}");
        let Some(mut kind) = gone(entry.file_type())? else {
            continue;
        };
        if kind.is_symlink() {
            match (depth, gone(std::fs::metadata(&path))?) {
                (0, Some(target)) if target.is_dir() => kind = target.file_type(),
                _ => {
                    tree.unsupported.push((child, "symlinks aren't followed"));
                    continue;
                }
            }
        }
        if kind.is_dir() {
            if name != ".chunks" {
                tree.folders.push(child.clone());
                walk(&path, &child, depth + 1, tree)?;
            }
        } else if kind.is_file() {
            // Temp files are `.<name>.<id>.part`; users can't make names
            // that start with a dot.
            if name == META_FILENAME {
                tree.metadata.push((child, path));
            } else if !(name.starts_with('.') && name.ends_with(".part")) {
                tree.files.push((child, path));
            }
        }
    }
    Ok(())
}

/// The parts of a file's `stat` that change when it does.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Stamp {
    pub size: u64,
    pub mtime_ns: i64,
    pub inode: u64,
}

impl Stamp {
    pub fn of(meta: &Metadata) -> Self {
        let mtime_ns = meta
            .modified()
            .ok()
            .and_then(|t| t.duration_since(std::time::UNIX_EPOCH).ok())
            .map_or(0, |d| i64::try_from(d.as_nanos()).unwrap_or(i64::MAX));
        #[cfg(unix)]
        let inode = std::os::unix::fs::MetadataExt::ino(meta);
        #[cfg(not(unix))]
        let inode = 0;
        Self {
            size: meta.len(),
            mtime_ns,
            inode,
        }
    }
}

pub struct Hashed {
    pub sha256: String,
    pub size: u64,
    /// It has a server-side encryption header and its trailing hash matches.
    pub intact: bool,
}

/// Hash `file` from its current position, checking the server-side format in
/// the same pass: a header, and the SHA-256 of everything before the last 32
/// bytes in those bytes.
pub fn hash(file: &mut File) -> io::Result<Hashed> {
    let mut whole = Sha256::new();
    let mut body = Sha256::new();
    // The bytes that may still turn out to be the trailer.
    let mut tail: Vec<u8> = Vec::new();
    let mut head: Vec<u8> = Vec::new();
    let mut size = 0u64;
    let mut buffer = vec![0u8; 256 * 1024];
    loop {
        let read = match file.read(&mut buffer) {
            Ok(0) => break,
            Ok(read) => read,
            Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
            Err(e) => return Err(e),
        };
        let chunk = &buffer[..read];
        size += read as u64;
        whole.update(chunk);
        head.extend_from_slice(&chunk[..chunk.len().min(MAGIC_LEN - head.len())]);
        tail.extend_from_slice(chunk);
        let settled = tail.len().saturating_sub(TRAILER);
        body.update(&tail[..settled]);
        tail.drain(..settled);
    }
    let intact = size >= (MAGIC_LEN + TRAILER) as u64
        && MAGICS.contains(&head.as_slice())
        && body.finalize().as_slice() == tail.as_slice();
    Ok(Hashed {
        sha256: hex::encode(whole.finalize()),
        size,
        intact,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn hashed(bytes: &[u8]) -> Hashed {
        let tmp = tempfile::tempdir().unwrap();
        let path = tmp.path().join("f");
        std::fs::write(&path, bytes).unwrap();
        hash(&mut File::open(path).unwrap()).unwrap()
    }

    fn sealed(magic: &[u8], payload: usize) -> Vec<u8> {
        let mut bytes = magic.to_vec();
        bytes.extend(std::iter::repeat_n(7u8, payload));
        let trailer = Sha256::digest(&bytes);
        bytes.extend_from_slice(&trailer);
        bytes
    }

    #[test]
    fn checks_the_header_and_trailer_of_any_size() {
        for payload in [0, 1, 40, 256 * 1024 - 3, 256 * 1024, 700_000] {
            let bytes = sealed(b"ID\x02", payload);
            let got = hashed(&bytes);
            assert!(got.intact, "{payload}");
            assert_eq!(got.size, bytes.len() as u64);
            assert_eq!(got.sha256, hex::encode(Sha256::digest(&bytes)));
        }
        assert!(hashed(&sealed(b"ID\x01", 5)).intact);
        assert!(!hashed(&sealed(b"PK\x03", 5)).intact);
        assert!(!hashed(b"").intact);
        assert!(!hashed(b"ID\x02").intact);
        let mut flipped = sealed(b"ID\x02", 100);
        flipped[50] ^= 1;
        assert!(!hashed(&flipped).intact);
        let mut short = sealed(b"ID\x02", 100);
        short.pop();
        assert!(!hashed(&short).intact);
    }

    #[test]
    fn lists_files_but_not_unfinished_writes() {
        let tmp = tempfile::tempdir().unwrap();
        let lib = tmp.path().join("libraries/a");
        std::fs::create_dir_all(lib.join("empty")).unwrap();
        std::fs::create_dir_all(lib.join(".trash/1")).unwrap();
        for name in [
            "doc",
            "video.part",
            ".doc.123.part",
            ".irondrive.meta",
            ".trash/1/old",
        ] {
            std::fs::write(lib.join(name), "x").unwrap();
        }
        #[cfg(unix)]
        std::os::unix::fs::symlink("doc", lib.join("link")).unwrap();

        let mut tree = Tree::default();
        list(tmp.path(), "libraries", &mut tree).unwrap();
        list(tmp.path(), "spaces", &mut tree).unwrap();
        let mut files: Vec<&str> = tree.files.iter().map(|f| f.0.as_str()).collect();
        files.sort_unstable();
        assert_eq!(
            files,
            [
                "libraries/a/.trash/1/old",
                "libraries/a/doc",
                "libraries/a/video.part"
            ]
        );
        assert_eq!(tree.metadata.len(), 1);
        assert!(tree.folders.contains(&"libraries/a/empty".to_string()));
        #[cfg(unix)]
        assert_eq!(tree.unsupported[0].0, "libraries/a/link");
    }
}
