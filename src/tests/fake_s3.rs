//! An S3 service in memory on a local port: path-style `PUT`, `GET`, `DELETE`
//! and `ListObjectsV2`, enough for the real client. Signatures aren't
//! checked; the access key id is, so that a wrong one is refused.

use std::collections::BTreeMap;
use std::io::{BufRead, BufReader, Read, Write};
use std::net::{TcpListener, TcpStream};
use std::sync::{Arc, Mutex};

use sha2::{Digest, Sha256};

/// The only access key id accepted.
pub const KEY_ID: &str = "test-key-id";

type Objects = Arc<Mutex<BTreeMap<String, Vec<u8>>>>;

/// Requests with this method, for a name holding this text, are refused.
type Refused = Arc<Mutex<Option<(&'static str, String)>>>;

pub struct FakeS3 {
    pub endpoint: String,
    /// Keyed by `bucket/key`.
    objects: Objects,
    refused: Refused,
}

impl FakeS3 {
    pub fn start() -> Self {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let endpoint = format!("http://{}", listener.local_addr().unwrap());
        let objects = Objects::default();
        let shared = objects.clone();
        let refused = Refused::default();
        let refusing = refused.clone();
        std::thread::spawn(move || {
            for stream in listener.incoming().flatten() {
                let objects = shared.clone();
                let refused = refusing.clone();
                std::thread::spawn(move || {
                    let _ = serve(stream, &objects, &refused);
                });
            }
        });
        Self {
            endpoint,
            objects,
            refused,
        }
    }

    pub fn refuse_uploads_of(&self, part: Option<&str>) {
        *self.refused.lock().unwrap() = part.map(|p| ("PUT", p.to_string()));
    }

    pub fn refuse_downloads_of(&self, part: Option<&str>) {
        *self.refused.lock().unwrap() = part.map(|p| ("GET", p.to_string()));
    }

    pub fn remove(&self, name: &str) {
        self.objects.lock().unwrap().remove(name);
    }

    pub fn names(&self) -> Vec<String> {
        self.objects.lock().unwrap().keys().cloned().collect()
    }

    pub fn insert(&self, name: &str, bytes: &[u8]) {
        self.objects
            .lock()
            .unwrap()
            .insert(name.to_string(), bytes.to_vec());
    }

    pub fn get(&self, name: &str) -> Option<Vec<u8>> {
        self.objects.lock().unwrap().get(name).cloned()
    }
}

fn serve(stream: TcpStream, objects: &Objects, refused: &Refused) -> std::io::Result<()> {
    let mut reader = BufReader::new(stream);
    let mut line = String::new();
    reader.read_line(&mut line)?;
    let mut parts = line.split_whitespace();
    let method = parts.next().unwrap_or_default().to_string();
    let target = parts.next().unwrap_or_default().to_string();

    let (mut length, mut chunked, mut allowed) = (0usize, false, false);
    let mut declared = String::new();
    loop {
        let mut header = String::new();
        if reader.read_line(&mut header)? == 0 || header.trim().is_empty() {
            break;
        }
        let Some((name, value)) = header.split_once(':') else {
            continue;
        };
        let value = value.trim();
        match name.to_ascii_lowercase().as_str() {
            "content-length" => length = value.parse().unwrap_or(0),
            "transfer-encoding" => chunked = value.contains("chunked"),
            "x-amz-content-sha256" => declared = value.to_string(),
            "authorization" => allowed = value.contains(&format!("Credential={KEY_ID}/")),
            _ => {}
        }
    }
    let mut body = Vec::new();
    if chunked {
        loop {
            let mut size = String::new();
            reader.read_line(&mut size)?;
            let size = usize::from_str_radix(size.trim(), 16).unwrap_or(0);
            let mut chunk = vec![0; size + 2];
            reader.read_exact(&mut chunk)?;
            if size == 0 {
                break;
            }
            body.extend_from_slice(&chunk[..size]);
        }
    } else {
        body.resize(length, 0);
        reader.read_exact(&mut body)?;
    }

    let (path, query) = target.split_once('?').unwrap_or((&target, ""));
    let path = decode(path.trim_start_matches('/'));
    let (status, reply) = if !allowed {
        (
            "403 Forbidden",
            b"<Error><Code>InvalidAccessKeyId</Code><Message>no such key</Message></Error>"
                .to_vec(),
        )
    } else {
        let mut objects = objects.lock().unwrap();
        match method.as_str() {
            "PUT" if hex::encode(Sha256::digest(&body)) != declared => (
                "400 Bad Request",
                b"<Error><Code>XAmzContentSHA256Mismatch</Code></Error>".to_vec(),
            ),
            _ if refused
                .lock()
                .unwrap()
                .as_ref()
                .is_some_and(|(m, part)| *m == method && path.contains(part.as_str())) =>
            {
                ("500 Internal Server Error", Vec::new())
            }
            "PUT" => {
                objects.insert(path, body);
                ("200 OK", Vec::new())
            }
            "GET" if query.contains("list-type=2") => {
                let prefix = query
                    .split('&')
                    .find_map(|p| p.strip_prefix("prefix="))
                    .map(decode)
                    .unwrap_or_default();
                let bucket = format!("{}/", path.trim_end_matches('/'));
                let mut xml = String::from("<ListBucketResult><IsTruncated>false</IsTruncated>");
                for (name, bytes) in objects.iter() {
                    let Some(key) = name.strip_prefix(&bucket) else {
                        continue;
                    };
                    if key.starts_with(&prefix) {
                        let size = bytes.len();
                        xml.push_str(&format!(
                            "<Contents><Key>{key}</Key><Size>{size}</Size></Contents>"
                        ));
                    }
                }
                xml.push_str("</ListBucketResult>");
                ("200 OK", xml.into_bytes())
            }
            "GET" => match objects.get(&path) {
                Some(bytes) => ("200 OK", bytes.clone()),
                None => ("404 Not Found", Vec::new()),
            },
            "DELETE" => {
                objects.remove(&path);
                ("204 No Content", Vec::new())
            }
            _ => ("405 Method Not Allowed", Vec::new()),
        }
    };

    let mut stream = reader.into_inner();
    write!(
        stream,
        "HTTP/1.1 {status}\r\ncontent-length: {}\r\nconnection: close\r\n\r\n",
        reply.len()
    )?;
    stream.write_all(&reply)?;
    stream.flush()
}

fn decode(value: &str) -> String {
    let bytes = value.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        let hex = (bytes[i] == b'%')
            .then(|| value.get(i + 1..i + 3))
            .flatten()
            .and_then(|h| u8::from_str_radix(h, 16).ok());
        match hex {
            Some(byte) => {
                out.push(byte);
                i += 3;
            }
            None => {
                out.push(bytes[i]);
                i += 1;
            }
        }
    }
    String::from_utf8_lossy(&out).into_owned()
}
