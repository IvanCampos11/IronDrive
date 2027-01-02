//! What the file backup needs on top of [`Store`](super::Store): objects in
//! subfolders, uploads from an open file and a listing with sizes.

use std::collections::HashMap;
use std::fs::File;
use std::io::{self, Read, Seek, SeekFrom, Write};
use std::path::Path;

use sha2::{Digest, Sha256};

use super::{check, parse_list, to_io, xml_text, Bucket, EMPTY_SHA256, MAX_LIST_BODY};

/// Largest object [`Bucket::put_open_file`] takes.
pub const MAX_OBJECT: u64 = super::MAX_SINGLE_PUT;

impl Bucket {
    /// Upload `len` bytes from the start of `file` as `name` (which may
    /// contain `/`). The service refuses them if their SHA-256 isn't
    /// `sha256`.
    pub fn put_open_file(&self, name: &str, file: &File, len: u64, sha256: &str) -> io::Result<()> {
        let mut file = file.try_clone()?;
        file.seek(SeekFrom::Start(0))?;
        let (url, headers) = self.request("PUT", &self.object_path(name), &[], sha256);
        let mut request = self.agent.put(&url);
        for (k, v) in &headers {
            request = request.header(k, v);
        }
        let mut body = file.take(len);
        let response = request
            .header("content-type", "application/octet-stream")
            .header("content-length", len.to_string())
            .send(ureq::SendBody::from_reader(&mut body))
            .map_err(to_io)?;
        check(response).map(|_| ())
    }

    /// Download `name` into `dest`, which must not exist, and return the
    /// SHA-256 and size of what arrived. Reading stops one byte past
    /// `limit`, so a longer object never matches an expected size and can't
    /// fill the disk. A missing object is `NotFound`.
    pub fn get_hashed(&self, name: &str, dest: &Path, limit: u64) -> io::Result<(String, u64)> {
        let (url, headers) = self.request("GET", &self.object_path(name), &[], EMPTY_SHA256);
        let mut request = self.agent.get(&url);
        for (k, v) in &headers {
            request = request.header(k, v);
        }
        let response = check(request.call().map_err(to_io)?)?;
        let mut body = response
            .into_body()
            .into_reader()
            .take(limit.saturating_add(1));
        let mut out = File::create_new(dest)?;
        let (mut hasher, mut size) = (Sha256::new(), 0u64);
        let mut buffer = vec![0u8; 256 * 1024];
        loop {
            let read = match body.read(&mut buffer) {
                Ok(0) => break,
                Ok(read) => read,
                Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
                Err(e) => return Err(e),
            };
            hasher.update(&buffer[..read]);
            out.write_all(&buffer[..read])?;
            size += read as u64;
        }
        out.sync_all()?;
        Ok((hex::encode(hasher.finalize()), size))
    }

    /// The contents of `name`, `None` if there's no such object. For small
    /// objects: anything over `limit` bytes is an error.
    pub fn get_small(&self, name: &str, limit: u64) -> io::Result<Option<Vec<u8>>> {
        let (url, headers) = self.request("GET", &self.object_path(name), &[], EMPTY_SHA256);
        let mut request = self.agent.get(&url);
        for (k, v) in &headers {
            request = request.header(k, v);
        }
        let response = match check(request.call().map_err(to_io)?) {
            Ok(response) => response,
            Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(None),
            Err(e) => return Err(e),
        };
        response
            .into_body()
            .with_config()
            .limit(limit)
            .read_to_vec()
            .map(Some)
            .map_err(to_io)
    }

    /// Every object below `folder` (no slash at either end), however deep,
    /// as its name relative to `folder` and its size.
    pub fn list_sizes(&self, folder: &str) -> io::Result<HashMap<String, u64>> {
        let prefix = format!("{}/", self.config.key(folder));
        let mut objects = HashMap::new();
        let mut token: Option<String> = None;
        loop {
            let mut query = vec![("list-type", "2"), ("prefix", prefix.as_str())];
            if let Some(token) = &token {
                query.push(("continuation-token", token));
            }
            let (url, headers) = self.request("GET", "", &query, EMPTY_SHA256);
            let mut request = self.agent.get(&url);
            for (k, v) in &headers {
                request = request.header(k, v);
            }
            let body = check(request.call().map_err(to_io)?)?
                .into_body()
                .with_config()
                .limit(MAX_LIST_BODY)
                .read_to_string()
                .map_err(to_io)?;
            for entry in body.split("<Contents>").skip(1) {
                let key = xml_text(entry, "Key");
                let size = xml_text(entry, "Size").and_then(|s| s.parse().ok());
                let (Some(key), Some(size)) = (key, size) else {
                    return Err(io::Error::other("unreadable bucket listing"));
                };
                if let Some(name) = key.strip_prefix(&prefix) {
                    objects.insert(name.to_string(), size);
                }
            }
            match parse_list(&body).next_token {
                Some(next) => token = Some(next),
                None => return Ok(objects),
            }
        }
    }
}
