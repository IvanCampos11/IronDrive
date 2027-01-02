//! Listing sets and restoring one into an empty folder (design §6).
//!
//! Needs the bucket and the archive key, nothing from the old server, and
//! only ever reads the bucket. The result is laid out like `irondrive backup
//! <folder>`: `db/irondrive.db` and `data/`.
//!
//! Everything is downloaded into [`PARTIAL`] inside the destination and moved
//! into place at the end. A run that stops (network, full disk) leaves that
//! folder behind and the next one continues from it. An object the bucket
//! doesn't have, or has with other contents, doesn't stop the run: it's
//! listed in [`Restored::problems`].

use std::collections::HashMap;
use std::fmt;
use std::fs::{self, File};
use std::io::{self, Write};
use std::path::{Component, Path, PathBuf};

use base64::Engine;

use super::manifest::{Manifest, Object, FORMAT};
use super::{blocking, failed, walk, BackupError};
use crate::backup::archive::{self, ArchiveKeys};
use crate::backup::s3::{Bucket, S3Config};

/// Where an unfinished restore is kept, inside the destination.
pub const PARTIAL: &str = ".restore-partial";
/// In [`PARTIAL`]: the set being restored.
const MARKER: &str = "set";
/// Largest manifest worth downloading.
const MAX_MANIFEST: u64 = 1024 * 1024 * 1024;
/// The parts of the data folder a set can hold.
const TOPS: [&str; 3] = ["libraries", "spaces", "blobs"];

/// A complete set: one with a manifest.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SetRef {
    pub instance: String,
    /// `YYYYMMDD-HHMMSS`, UTC.
    pub time: String,
}

impl fmt::Display for SetRef {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}/{}", self.instance, self.time)
    }
}

impl SetRef {
    fn folder(&self) -> String {
        format!("files/{}/sets/{}", self.instance, self.time)
    }
}

/// What a restore wrote.
#[derive(Debug)]
pub struct Restored {
    pub set: SetRef,
    /// Files written, and their size.
    pub files: usize,
    pub bytes: u64,
    /// Paths that are missing, or aren't what was on the server, with why.
    pub problems: Vec<(String, String)>,
}

impl Restored {
    fn problem(&mut self, path: &str, why: &str) {
        self.problems.push((path.to_string(), why.to_string()));
    }
}

/// Every complete set in the bucket folder, newest first.
pub async fn list_sets(config: &S3Config) -> Result<Vec<SetRef>, BackupError> {
    let config = config.clone();
    blocking(move || sets_in(&Bucket::new(&config))).await
}

fn sets_in(bucket: &Bucket) -> io::Result<Vec<SetRef>> {
    let mut sets: Vec<SetRef> = bucket
        .list_sizes("files")?
        .keys()
        .filter_map(
            |name| match name.split('/').collect::<Vec<_>>().as_slice() {
                [instance, "sets", time, "manifest.enc"] => Some(SetRef {
                    instance: instance.to_string(),
                    time: time.to_string(),
                }),
                _ => None,
            },
        )
        .collect();
    sets.sort_by(|a, b| (&b.time, &b.instance).cmp(&(&a.time, &a.instance)));
    Ok(sets)
}

/// The set named by `wanted`: `latest`, `<time>`, `<instance>/latest` or
/// `<instance>/<time>`. `sets` is newest first. A name that fits sets of more
/// than one server is refused.
fn choose(sets: &[SetRef], wanted: &str) -> Result<SetRef, String> {
    let (instance, time) = match wanted.split_once('/') {
        Some((instance, time)) => (Some(instance), time),
        None => (None, wanted),
    };
    let mut fits = sets.iter().filter(|s| {
        instance.is_none_or(|i| s.instance == i) && (time == "latest" || s.time == time)
    });
    let first = fits
        .next()
        .ok_or_else(|| format!("no set called {wanted} (see `irondrive backup sets`)"))?;
    if fits.any(|other| other.instance != first.instance) {
        return Err(format!(
            "more than one server has sets in this folder; name one as <instance>/{time} \
             (see `irondrive backup sets`)"
        ));
    }
    Ok(first.clone())
}

/// Restore the set `wanted` into `dest`, which must be empty or new, or hold
/// an unfinished restore of the same set.
pub async fn restore(
    config: &S3Config,
    keys: ArchiveKeys,
    wanted: &str,
    dest: &Path,
) -> Result<Restored, BackupError> {
    let (config, wanted, dest) = (config.clone(), wanted.to_string(), dest.to_path_buf());
    let (bucket, set, manifest, partial, dest) = blocking(move || {
        let bucket = Bucket::new(&config);
        let resuming = check_destination(&dest)?;
        let sets = sets_in(&bucket)?;
        // `latest` means the set already being restored, if there is one.
        let wanted = match &resuming {
            Some(set) if wanted == "latest" => set.clone(),
            _ => wanted,
        };
        let set = choose(&sets, &wanted).map_err(failed)?;
        if resuming.as_ref().is_some_and(|s| *s != set.to_string()) {
            return Err(failed(format!(
                "{} holds an unfinished restore of another set; name that one or use another folder",
                dest.display()
            )));
        }
        let partial = prepare(&dest, &set)?;
        let manifest = fetch_manifest(&bucket, &set, &keys, &partial)?;
        fetch_database(&bucket, &set, &manifest.database, &keys, &partial)?;
        Ok::<_, BackupError>((bucket, set, manifest, partial, dest))
    })
    .await?;

    crate::backup::integrity_check(&partial.join("db/irondrive.db")).await?;

    blocking(move || {
        let mut restored = fetch_files(&bucket, set, &manifest, &partial)?;
        publish(&dest, &partial)?;
        restored.problems.sort();
        Ok::<_, BackupError>(restored)
    })
    .await
}

/// `dest` must be missing, empty, or hold an unfinished restore, whose set is
/// returned.
fn check_destination(dest: &Path) -> Result<Option<String>, BackupError> {
    let entries = match fs::read_dir(dest) {
        Ok(entries) => entries,
        Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(None),
        Err(e) => return Err(e.into()),
    };
    let names = entries
        .map(|e| e.map(|e| e.file_name().to_string_lossy().into_owned()))
        .collect::<io::Result<Vec<_>>>()?;
    let started = match fs::read_to_string(dest.join(PARTIAL).join(MARKER)) {
        Ok(set) => Some(set.trim().to_string()).filter(|s| !s.is_empty()),
        Err(e) if e.kind() == io::ErrorKind::NotFound => None,
        Err(e) => return Err(e.into()),
    };
    // `db` and `data` are there when a run stopped while moving them.
    let ours = |name: &str| name == PARTIAL || (started.is_some() && matches!(name, "db" | "data"));
    if !names.iter().all(|n| ours(n)) {
        return Err(failed(format!(
            "{} isn't empty; restore into a new or empty folder",
            dest.display()
        )));
    }
    Ok(started)
}

fn private_dir(path: &Path) -> io::Result<()> {
    let mut builder = fs::DirBuilder::new();
    builder.recursive(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::DirBuilderExt;
        builder.mode(0o700);
    }
    builder.create(path)
}

fn prepare(dest: &Path, set: &SetRef) -> io::Result<PathBuf> {
    let partial = dest.join(PARTIAL);
    private_dir(&partial)?;
    fs::write(partial.join(MARKER), set.to_string())?;
    for name in ["db", "data"] {
        let (published, unfinished) = (dest.join(name), partial.join(name));
        if published.try_exists()? && !unfinished.try_exists()? {
            fs::rename(published, &unfinished)?;
        }
        private_dir(&unfinished)?;
    }
    private_dir(&partial.join("tmp"))?;
    Ok(partial)
}

fn publish(dest: &Path, partial: &Path) -> io::Result<()> {
    for name in ["data", "db"] {
        fs::rename(partial.join(name), dest.join(name))?;
    }
    fs::remove_dir_all(partial)?;
    File::open(dest)?.sync_all()
}

fn fetch_manifest(
    bucket: &Bucket,
    set: &SetRef,
    keys: &ArchiveKeys,
    partial: &Path,
) -> Result<Manifest, BackupError> {
    let sealed = partial.join("tmp/manifest.enc");
    let plain = partial.join("tmp/manifest.json");
    remove_if_there(&sealed)?;
    remove_if_there(&plain)?;
    let name = format!("{}/manifest.enc", set.folder());
    bucket.get_hashed(&name, &sealed, MAX_MANIFEST)?;
    archive::decrypt_file(&sealed, &plain, keys)?;
    let manifest: Manifest = serde_json::from_slice(&fs::read(&plain)?)
        .map_err(|e| failed(format!("the manifest can't be read: {e}")))?;
    if manifest.format != FORMAT {
        return Err(failed(format!(
            "this set has format {}, which this version of IronDrive can't restore",
            manifest.format
        )));
    }
    if manifest.instance_id != set.instance {
        return Err(failed("the manifest belongs to another server"));
    }
    remove_if_there(&plain)?;
    Ok(manifest)
}

fn fetch_database(
    bucket: &Bucket,
    set: &SetRef,
    expected: &Object,
    keys: &ArchiveKeys,
    partial: &Path,
) -> Result<(), BackupError> {
    let sealed = partial.join("tmp/db.enc");
    let database = partial.join("db/irondrive.db");
    remove_if_there(&sealed)?;
    remove_if_there(&database)?;
    let name = format!("{}/db.enc", set.folder());
    let got = bucket.get_hashed(&name, &sealed, expected.size)?;
    if got != (expected.sha256.clone(), expected.size) {
        return Err(failed(
            "the set's database copy doesn't match its manifest; try an older set",
        ));
    }
    archive::decrypt_file(&sealed, &database, keys)?;
    fs::remove_file(sealed)?;
    Ok(())
}

fn remove_if_there(path: &Path) -> io::Result<()> {
    match fs::remove_file(path) {
        Err(e) if e.kind() != io::ErrorKind::NotFound => Err(e),
        _ => Ok(()),
    }
}

/// Whether a manifest path stays inside the parts of the data folder a set
/// can hold.
fn is_safe(path: &str) -> bool {
    let mut parts = Path::new(path).components();
    let top = matches!(parts.next(), Some(Component::Normal(t)) if TOPS.iter().any(|x| t == *x));
    top && parts.all(|c| matches!(c, Component::Normal(_)))
}

fn is_sha256(text: &str) -> bool {
    text.len() == 64
        && text
            .bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
}

/// A file being where a folder should be (or the reverse): both were in the
/// set, because something was replaced while it was made.
fn in_the_way(error: &io::Error) -> bool {
    matches!(
        error.kind(),
        io::ErrorKind::AlreadyExists | io::ErrorKind::NotADirectory | io::ErrorKind::IsADirectory
    )
}

/// Move `from` to `to`, creating the folders above it. `false` if another
/// entry is in the way.
fn place(from: &Path, to: &Path) -> io::Result<bool> {
    let moved = to
        .parent()
        .map_or(Ok(()), fs::create_dir_all)
        .and_then(|()| fs::rename(from, to));
    match moved {
        Ok(()) => Ok(true),
        Err(e) if in_the_way(&e) => Ok(false),
        Err(e) => Err(e),
    }
}

/// Whether `path` already holds `object`, from an earlier run.
fn holds(path: &Path, object: &Object) -> io::Result<bool> {
    match fs::symlink_metadata(path) {
        Ok(meta) if meta.is_file() && meta.len() == object.size => {
            Ok(walk::hash(&mut File::open(path)?)?.sha256 == object.sha256)
        }
        Ok(_) => Ok(false),
        Err(e)
            if matches!(
                e.kind(),
                io::ErrorKind::NotFound | io::ErrorKind::NotADirectory
            ) =>
        {
            Ok(false)
        }
        Err(e) => Err(e),
    }
}

/// Folders, the files kept in the manifest, and every listed object.
fn fetch_files(
    bucket: &Bucket,
    set: SetRef,
    manifest: &Manifest,
    partial: &Path,
) -> Result<Restored, BackupError> {
    const BLOCKED: &str = "not restored: a file and a folder in the set have the same name";
    const UNSAFE: &str = "not restored: the manifest has an unusable path or hash";
    let data = partial.join("data");
    let temp = partial.join("tmp/download");
    let mut restored = Restored {
        files: 0,
        bytes: 0,
        problems: Vec::new(),
        set,
    };

    for folder in &manifest.folders {
        if !is_safe(folder) {
            restored.problem(folder, UNSAFE);
            continue;
        }
        match fs::create_dir_all(data.join(folder)) {
            Ok(()) => {}
            Err(e) if in_the_way(&e) => restored.problem(folder, BLOCKED),
            Err(e) => return Err(e.into()),
        }
    }

    let base64 = base64::engine::general_purpose::STANDARD;
    for file in &manifest.inline {
        let bytes = base64.decode(&file.data);
        let (true, Ok(bytes)) = (is_safe(&file.path), bytes) else {
            restored.problem(&file.path, UNSAFE);
            continue;
        };
        remove_if_there(&temp)?;
        let mut out = File::create_new(&temp)?;
        out.write_all(&bytes)?;
        out.sync_all()?;
        if !place(&temp, &data.join(&file.path))? {
            restored.problem(&file.path, BLOCKED);
        }
    }

    // Where each object already is, so that equal files are fetched once.
    let mut fetched: HashMap<&str, PathBuf> = HashMap::new();
    for file in &manifest.files {
        let object = &file.object;
        if !is_safe(&file.path) || !is_sha256(&object.sha256) {
            restored.problem(&file.path, UNSAFE);
            continue;
        }
        let target = data.join(&file.path);
        if !holds(&target, object)? {
            remove_if_there(&temp)?;
            if let Some(twin) = fetched.get(object.sha256.as_str()) {
                fs::copy(twin, &temp)?;
                File::open(&temp)?.sync_all()?;
            } else {
                let name = format!(
                    "files/{}/objects/{}/{}",
                    restored.set.instance,
                    &object.sha256[..2],
                    object.sha256
                );
                match bucket.get_hashed(&name, &temp, object.size) {
                    Ok(got) if got == (object.sha256.clone(), object.size) => {}
                    Ok(_) => {
                        restored.problem(&file.path, "damaged in the bucket");
                        continue;
                    }
                    Err(e) if e.kind() == io::ErrorKind::NotFound => {
                        restored.problem(&file.path, "missing from the bucket");
                        continue;
                    }
                    Err(e) => {
                        return Err(failed(format!(
                            "download failed: {e}. Run the same command again to continue"
                        )))
                    }
                }
            }
            if !place(&temp, &target)? {
                restored.problem(&file.path, BLOCKED);
                continue;
            }
        }
        fetched.insert(&object.sha256, target);
        restored.files += 1;
        restored.bytes += object.size;
    }

    for skipped in &manifest.skipped {
        let what = if skipped.kept_earlier_copy {
            "restored from an earlier copy"
        } else {
            "not in the set"
        };
        restored.problem(&skipped.path, &format!("{what}: {}", skipped.reason));
    }
    Ok(restored)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn set(instance: &str, time: &str) -> SetRef {
        SetRef {
            instance: instance.into(),
            time: time.into(),
        }
    }

    #[test]
    fn a_set_name_must_point_at_one_server() {
        let sets = [set("b", "3"), set("a", "2"), set("a", "1")];
        assert_eq!(choose(&sets[1..], "latest").unwrap(), sets[1]);
        assert_eq!(choose(&sets, "1").unwrap(), sets[2]);
        assert_eq!(choose(&sets, "a/latest").unwrap(), sets[1]);
        assert!(choose(&sets, "latest").is_err());
        assert!(choose(&sets, "4").is_err());
        assert!(choose(&sets, "c/latest").is_err());
    }

    #[test]
    fn paths_stay_inside_the_data_folder() {
        for good in ["libraries", "spaces/s/a b/.trash/1", "blobs/objects/x"] {
            assert!(is_safe(good), "{good}");
        }
        for bad in [
            "",
            ".secret_key",
            "db/irondrive.db",
            "/spaces/s",
            "spaces/../../x",
            "../spaces",
        ] {
            assert!(!is_safe(bad), "{bad}");
        }
    }
}
