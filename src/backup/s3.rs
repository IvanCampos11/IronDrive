//! Off-site copies of backup archives in an S3-compatible bucket.
//!
//! A small S3 client: `PUT`, `GET`, `DELETE` and `ListObjectsV2`, signed with
//! AWS Signature Version 4, over `ureq` with rustls. Works with AWS S3 and
//! S3-compatible services (Backblaze B2, Cloudflare R2, Wasabi, MinIO,
//! Garage…). Only archives that are already encrypted are uploaded; see
//! [`super::upload_and_prune`].
//!
//! Calls block; run them from `spawn_blocking`.

pub mod objects;

use std::io::{self, Read, Write};
use std::path::Path;
use std::sync::Arc;
use std::time::Duration;

use chrono::{DateTime, Utc};
use hmac::{Hmac, KeyInit, Mac};
use sha2::{Digest, Sha256};

/// Largest object a single `PUT` may create.
const MAX_SINGLE_PUT: u64 = 5 * 1024 * 1024 * 1024;
/// Error responses are short XML documents; don't read more than this.
const MAX_ERROR_BODY: u64 = 64 * 1024;
/// Listing pages are at most 1000 keys.
const MAX_LIST_BODY: u64 = 4 * 1024 * 1024;
/// SHA-256 of an empty payload.
const EMPTY_SHA256: &str = "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855";

/// Bucket settings, from `IRONDRIVE_BACKUP_S3_*`.
#[derive(Clone, PartialEq)]
pub struct S3Config {
    pub bucket: String,
    /// `None` for AWS S3; otherwise the service's endpoint.
    pub endpoint: Option<Endpoint>,
    pub region: String,
    /// Folder inside the bucket, without slashes at either end.
    pub prefix: Option<String>,
    pub access_key_id: String,
    pub secret_access_key: String,
}

impl std::fmt::Debug for S3Config {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("S3Config")
            .field("bucket", &self.bucket)
            .field("endpoint", &self.endpoint)
            .field("region", &self.region)
            .field("prefix", &self.prefix)
            .field("access_key_id", &self.access_key_id)
            .field("secret_access_key", &"<redacted>")
            .finish()
    }
}

/// Scheme, host (with port) and optional base path of a custom endpoint.
#[derive(Debug, Clone, PartialEq)]
pub struct Endpoint {
    pub https: bool,
    pub host: String,
    /// Empty, or `/path` without a trailing slash.
    pub base_path: String,
}

impl Endpoint {
    /// Parse `https://host[:port][/path]`. A missing scheme means HTTPS;
    /// `http://` needs `allow_http`.
    pub fn parse(value: &str, allow_http: bool) -> Result<Self, String> {
        let value = value.trim();
        let (https, rest) = if let Some(rest) = value.strip_prefix("https://") {
            (true, rest)
        } else if let Some(rest) = value.strip_prefix("http://") {
            if !allow_http {
                return Err(format!(
                    "{value} is plain HTTP; set IRONDRIVE_BACKUP_S3_ALLOW_HTTP=true to allow it"
                ));
            }
            (false, rest)
        } else if value.contains("://") {
            return Err(format!("{value}: only http:// and https:// are supported"));
        } else {
            (true, value)
        };
        let (host, path) = match rest.find('/') {
            Some(i) => (&rest[..i], rest[i..].trim_end_matches('/')),
            None => (rest, ""),
        };
        if host.is_empty() || host.contains(['@', '?', '#', ' ']) || path.contains(['?', '#', ' '])
        {
            return Err(format!("{value} is not a valid endpoint URL"));
        }
        Ok(Self {
            https,
            host: host.to_string(),
            base_path: path.to_string(),
        })
    }

    fn url_base(&self) -> String {
        let scheme = if self.https { "https" } else { "http" };
        format!("{scheme}://{}", self.host)
    }
}

/// `IRONDRIVE_BACKUP_S3_ALLOW_HTTP`, off unless set.
pub fn allow_http(var: impl Fn(&str) -> Option<String>) -> Result<bool, String> {
    match var("IRONDRIVE_BACKUP_S3_ALLOW_HTTP") {
        Some(v) => v.parse::<bool>().map_err(|e| {
            format!("IRONDRIVE_BACKUP_S3_ALLOW_HTTP is set but could not be parsed: {e}")
        }),
        None => Ok(false),
    }
}

impl S3Config {
    /// Read the `IRONDRIVE_BACKUP_S3_*` settings through `var`. `Ok(None)`
    /// when no bucket is set.
    pub fn from_vars(var: impl Fn(&str) -> Option<String>) -> Result<Option<Self>, String> {
        let Some(bucket) = var("IRONDRIVE_BACKUP_S3_BUCKET") else {
            return Ok(None);
        };
        if bucket.contains('/') {
            return Err(format!(
                "IRONDRIVE_BACKUP_S3_BUCKET must be a bucket name, not a path: {bucket}"
            ));
        }
        let allow_http = allow_http(&var)?;
        let endpoint = var("IRONDRIVE_BACKUP_S3_ENDPOINT")
            .map(|e| {
                Endpoint::parse(&e, allow_http)
                    .map_err(|m| format!("IRONDRIVE_BACKUP_S3_ENDPOINT: {m}"))
            })
            .transpose()?;
        let (Some(access_key_id), Some(secret_access_key)) = (
            var("IRONDRIVE_BACKUP_S3_ACCESS_KEY_ID"),
            var("IRONDRIVE_BACKUP_S3_SECRET_ACCESS_KEY"),
        ) else {
            return Err("IRONDRIVE_BACKUP_S3_BUCKET is set, so IRONDRIVE_BACKUP_S3_ACCESS_KEY_ID and IRONDRIVE_BACKUP_S3_SECRET_ACCESS_KEY are needed too".into());
        };
        Ok(Some(Self {
            bucket,
            endpoint,
            region: var("IRONDRIVE_BACKUP_S3_REGION").unwrap_or_else(|| "us-east-1".into()),
            prefix: var("IRONDRIVE_BACKUP_S3_PREFIX")
                .map(|p| p.trim_matches('/').to_string())
                .filter(|p| !p.is_empty()),
            access_key_id,
            secret_access_key,
        }))
    }

    /// `s3://bucket/prefix/`, plus the endpoint host when it isn't AWS.
    pub fn describe(&self) -> String {
        let place = match &self.prefix {
            Some(prefix) => format!("s3://{}/{prefix}/", self.bucket),
            None => format!("s3://{}/", self.bucket),
        };
        match &self.endpoint {
            Some(endpoint) => format!("{place} on {}", endpoint.host),
            None => place,
        }
    }

    /// Host, and the path of the bucket root on that host. Custom endpoints
    /// use path-style addressing (`host/bucket/key`), which every
    /// S3-compatible service supports; AWS uses virtual-hosted style unless
    /// the bucket name has dots (which break TLS on `*.s3.amazonaws.com`).
    fn location(&self) -> (String, String, String) {
        match &self.endpoint {
            Some(endpoint) => (
                endpoint.url_base(),
                endpoint.host.clone(),
                format!("{}/{}", endpoint.base_path, uri_encode(&self.bucket, false)),
            ),
            None if !self.bucket.contains('.') => {
                let host = format!("{}.s3.{}.amazonaws.com", self.bucket, self.region);
                (format!("https://{host}"), host, String::new())
            }
            None => {
                let host = format!("s3.{}.amazonaws.com", self.region);
                (
                    format!("https://{host}"),
                    host,
                    format!("/{}", uri_encode(&self.bucket, false)),
                )
            }
        }
    }

    fn key(&self, name: &str) -> String {
        match &self.prefix {
            Some(prefix) => format!("{prefix}/{name}"),
            None => name.to_string(),
        }
    }
}

/// Where archives go: an S3 bucket, or a stand-in in tests. Calls block.
pub trait Store {
    /// Upload the file at `source` as `name`.
    fn put_file(&self, name: &str, source: &Path) -> io::Result<()>;
    /// Download `name` into `dest`, which must not exist.
    fn get_file(&self, name: &str, dest: &Path) -> io::Result<()>;
    /// Names of the objects directly in the folder.
    fn list(&self) -> io::Result<Vec<String>>;
    /// Delete `name`; a missing object is not an error.
    fn delete(&self, name: &str) -> io::Result<()>;
}

/// A connected bucket.
pub struct Bucket {
    config: S3Config,
    agent: ureq::Agent,
}

impl Bucket {
    pub fn new(config: &S3Config) -> Self {
        // rustls deprecates its ring provider because it has no post-quantum
        // key exchange. The alternative (aws-lc-rs) needs a C/cmake build;
        // classical X25519/ECDHE is fine for uploading archives that are
        // already encrypted.
        #[allow(deprecated)]
        let provider = rustls::crypto::ring::default_provider();
        let tls = ureq::tls::TlsConfig::builder()
            .provider(ureq::tls::TlsProvider::Rustls)
            .unversioned_rustls_crypto_provider(Arc::new(provider))
            .build();
        let agent = ureq::Agent::config_builder()
            .tls_config(tls)
            .http_status_as_error(false)
            // A redirect would resend a request signed for another URL.
            .max_redirects(0)
            .timeout_connect(Some(Duration::from_secs(15)))
            .timeout_recv_response(Some(Duration::from_secs(120)))
            .timeout_global(Some(Duration::from_secs(6 * 3600)))
            .build()
            .new_agent();
        Self {
            config: config.clone(),
            agent,
        }
    }

    /// Signed request for `path` (already URI-encoded, relative to the
    /// bucket root) with `query` (unencoded pairs).
    fn request(
        &self,
        method: &str,
        path: &str,
        query: &[(&str, &str)],
        payload_sha256: &str,
    ) -> (String, Vec<(String, String)>) {
        let (base, host, root) = self.config.location();
        let canonical_uri = format!("{root}/{path}");
        let query = canonical_query(query);
        let headers = sign(
            &Signing {
                method,
                host: &host,
                canonical_uri: &canonical_uri,
                canonical_query: &query,
                payload_sha256,
                region: &self.config.region,
                access_key_id: &self.config.access_key_id,
                secret_access_key: &self.config.secret_access_key,
            },
            Utc::now(),
        );
        let url = if query.is_empty() {
            format!("{base}{canonical_uri}")
        } else {
            format!("{base}{canonical_uri}?{query}")
        };
        (url, headers)
    }

    fn object_path(&self, name: &str) -> String {
        uri_encode(&self.config.key(name), false)
    }
}

impl Store for Bucket {
    fn put_file(&self, name: &str, source: &Path) -> io::Result<()> {
        let size = std::fs::metadata(source)?.len();
        if size > MAX_SINGLE_PUT {
            return Err(io::Error::other(format!(
                "{name} is larger than 5 GiB, the most a single upload can hold"
            )));
        }
        let hash = sha256_file(source)?;
        let (url, headers) = self.request("PUT", &self.object_path(name), &[], &hash);
        let mut request = self.agent.put(&url);
        for (k, v) in &headers {
            request = request.header(k, v);
        }
        let file = std::fs::File::open(source)?;
        let response = request
            .header("content-type", "application/octet-stream")
            .send(file)
            .map_err(to_io)?;
        check(response).map(|_| ())
    }

    fn get_file(&self, name: &str, dest: &Path) -> io::Result<()> {
        let (url, headers) = self.request("GET", &self.object_path(name), &[], EMPTY_SHA256);
        let mut request = self.agent.get(&url);
        for (k, v) in &headers {
            request = request.header(k, v);
        }
        let response = check(request.call().map_err(to_io)?)?;
        let mut out = std::fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(dest)?;
        let copied = io::copy(&mut response.into_body().into_reader(), &mut out)
            .and_then(|_| out.flush())
            .and_then(|_| out.sync_all());
        if copied.is_err() {
            drop(out);
            let _ = std::fs::remove_file(dest);
        }
        copied
    }

    fn list(&self) -> io::Result<Vec<String>> {
        let folder = self.config.prefix.as_ref().map(|p| format!("{p}/"));
        let mut names = Vec::new();
        let mut token: Option<String> = None;
        loop {
            let mut query = vec![("list-type", "2"), ("delimiter", "/")];
            if let Some(folder) = &folder {
                query.push(("prefix", folder.as_str()));
            }
            if let Some(token) = &token {
                query.push(("continuation-token", token.as_str()));
            }
            let (url, headers) = self.request("GET", "", &query, EMPTY_SHA256);
            let mut request = self.agent.get(&url);
            for (k, v) in &headers {
                request = request.header(k, v);
            }
            let response = check(request.call().map_err(to_io)?)?;
            let body = response
                .into_body()
                .with_config()
                .limit(MAX_LIST_BODY)
                .read_to_string()
                .map_err(to_io)?;
            let page = parse_list(&body);
            names.extend(page.keys.into_iter().filter_map(|key| {
                let name = match &folder {
                    Some(folder) => key.strip_prefix(folder.as_str())?.to_string(),
                    None => key,
                };
                (!name.is_empty() && !name.contains('/')).then_some(name)
            }));
            match page.next_token {
                Some(next) => token = Some(next),
                None => break,
            }
        }
        Ok(names)
    }

    fn delete(&self, name: &str) -> io::Result<()> {
        let (url, headers) = self.request("DELETE", &self.object_path(name), &[], EMPTY_SHA256);
        let mut request = self.agent.delete(&url);
        for (k, v) in &headers {
            request = request.header(k, v);
        }
        let response = request.call().map_err(to_io)?;
        if response.status().as_u16() == 404 {
            return Ok(());
        }
        check(response).map(|_| ())
    }
}

/// Pass a 2xx response through; turn anything else into an error with the
/// service's error code and message.
fn check(
    response: ureq::http::Response<ureq::Body>,
) -> io::Result<ureq::http::Response<ureq::Body>> {
    let status = response.status();
    if status.is_success() {
        return Ok(response);
    }
    let body = response
        .into_body()
        .with_config()
        .limit(MAX_ERROR_BODY)
        .read_to_string()
        .unwrap_or_default();
    let code = xml_text(&body, "Code");
    let message = xml_text(&body, "Message");
    let detail = match (code, message) {
        (Some(code), Some(message)) => format!("{code}: {message}"),
        (Some(code), None) => code,
        (None, Some(message)) => message,
        (None, None) => status
            .canonical_reason()
            .unwrap_or("unexpected response")
            .to_string(),
    };
    let kind = if status.as_u16() == 404 {
        io::ErrorKind::NotFound
    } else {
        io::ErrorKind::Other
    };
    Err(io::Error::new(
        kind,
        format!("HTTP {}: {detail}", status.as_u16()),
    ))
}

fn to_io(error: ureq::Error) -> io::Error {
    match error {
        ureq::Error::Io(e) => e,
        other => io::Error::other(other),
    }
}

fn sha256_file(path: &Path) -> io::Result<String> {
    let mut file = std::fs::File::open(path)?;
    let mut hasher = Sha256::new();
    let mut buffer = Vec::with_capacity(256 * 1024);
    loop {
        buffer.clear();
        let read = (&mut file).take(256 * 1024).read_to_end(&mut buffer)?;
        if read == 0 {
            break;
        }
        hasher.update(&buffer);
    }
    Ok(hex::encode(hasher.finalize()))
}

// ---------------------------------------------------------------------------
// Signature Version 4
// ---------------------------------------------------------------------------

struct Signing<'a> {
    method: &'a str,
    host: &'a str,
    /// URI-encoded path, starting with `/`.
    canonical_uri: &'a str,
    /// From [`canonical_query`].
    canonical_query: &'a str,
    payload_sha256: &'a str,
    region: &'a str,
    access_key_id: &'a str,
    secret_access_key: &'a str,
}

/// Headers to send with a request: `host`, `x-amz-content-sha256`,
/// `x-amz-date` and `authorization`.
fn sign(req: &Signing<'_>, now: DateTime<Utc>) -> Vec<(String, String)> {
    let amz_date = now.format("%Y%m%dT%H%M%SZ").to_string();
    let date = &amz_date[..8];
    let signed_headers = "host;x-amz-content-sha256;x-amz-date";
    let canonical_request = format!(
        "{}\n{}\n{}\nhost:{}\nx-amz-content-sha256:{}\nx-amz-date:{}\n\n{}\n{}",
        req.method,
        req.canonical_uri,
        req.canonical_query,
        req.host,
        req.payload_sha256,
        amz_date,
        signed_headers,
        req.payload_sha256
    );
    let scope = format!("{date}/{}/s3/aws4_request", req.region);
    let string_to_sign = format!(
        "AWS4-HMAC-SHA256\n{amz_date}\n{scope}\n{}",
        hex::encode(Sha256::digest(canonical_request.as_bytes()))
    );
    let secret = format!("AWS4{}", req.secret_access_key);
    let mut key = hmac(secret.as_bytes(), date.as_bytes());
    for part in [req.region, "s3", "aws4_request"] {
        key = hmac(&key, part.as_bytes());
    }
    let signature = hex::encode(hmac(&key, string_to_sign.as_bytes()));
    vec![
        ("host".into(), req.host.to_string()),
        ("x-amz-content-sha256".into(), req.payload_sha256.to_string()),
        ("x-amz-date".into(), amz_date.clone()),
        (
            "authorization".into(),
            format!(
                "AWS4-HMAC-SHA256 Credential={}/{scope}, SignedHeaders={signed_headers}, Signature={signature}",
                req.access_key_id
            ),
        ),
    ]
}

fn hmac(key: &[u8], data: &[u8]) -> Vec<u8> {
    let mut mac = Hmac::<Sha256>::new_from_slice(key).expect("HMAC takes keys of any length");
    mac.update(data);
    mac.finalize().into_bytes().to_vec()
}

/// Percent-encode everything but `A-Z a-z 0-9 - _ . ~` (and `/` when
/// `encode_slash` is false), as SigV4 requires.
fn uri_encode(value: &str, encode_slash: bool) -> String {
    let mut out = String::with_capacity(value.len());
    for byte in value.bytes() {
        match byte {
            b'A'..=b'Z' | b'a'..=b'z' | b'0'..=b'9' | b'-' | b'_' | b'.' | b'~' => {
                out.push(byte as char)
            }
            b'/' if !encode_slash => out.push('/'),
            _ => out.push_str(&format!("%{byte:02X}")),
        }
    }
    out
}

/// Encoded `k=v` pairs sorted by key, joined with `&`.
fn canonical_query(query: &[(&str, &str)]) -> String {
    let mut pairs: Vec<(String, String)> = query
        .iter()
        .map(|(k, v)| (uri_encode(k, true), uri_encode(v, true)))
        .collect();
    pairs.sort();
    pairs
        .into_iter()
        .map(|(k, v)| format!("{k}={v}"))
        .collect::<Vec<_>>()
        .join("&")
}

// ---------------------------------------------------------------------------
// ListObjectsV2 responses
// ---------------------------------------------------------------------------

struct ListPage {
    keys: Vec<String>,
    next_token: Option<String>,
}

fn parse_list(xml: &str) -> ListPage {
    let truncated = xml_text(xml, "IsTruncated").is_some_and(|v| v == "true");
    ListPage {
        keys: xml_all(xml, "Key"),
        next_token: if truncated {
            xml_text(xml, "NextContinuationToken")
        } else {
            None
        },
    }
}

/// Text of every `<tag>…</tag>` element, unescaped.
fn xml_all(xml: &str, tag: &str) -> Vec<String> {
    let (open, close) = (format!("<{tag}>"), format!("</{tag}>"));
    let mut out = Vec::new();
    let mut rest = xml;
    while let Some(start) = rest.find(&open) {
        rest = &rest[start + open.len()..];
        let Some(end) = rest.find(&close) else { break };
        out.push(xml_unescape(&rest[..end]));
        rest = &rest[end + close.len()..];
    }
    out
}

fn xml_text(xml: &str, tag: &str) -> Option<String> {
    xml_all(xml, tag).into_iter().next()
}

fn xml_unescape(text: &str) -> String {
    let mut out = String::with_capacity(text.len());
    let mut rest = text;
    while let Some(amp) = rest.find('&') {
        out.push_str(&rest[..amp]);
        rest = &rest[amp..];
        let Some(semi) = rest.find(';') else { break };
        let entity = &rest[1..semi];
        let decoded = match entity {
            "amp" => Some('&'),
            "lt" => Some('<'),
            "gt" => Some('>'),
            "quot" => Some('"'),
            "apos" => Some('\''),
            _ => entity
                .strip_prefix("#x")
                .and_then(|h| u32::from_str_radix(h, 16).ok())
                .or_else(|| entity.strip_prefix('#').and_then(|d| d.parse().ok()))
                .and_then(char::from_u32),
        };
        match decoded {
            Some(c) => {
                out.push(c);
                rest = &rest[semi + 1..];
            }
            None => {
                out.push('&');
                rest = &rest[1..];
            }
        }
    }
    out.push_str(rest);
    out
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;
    use std::collections::HashMap;

    fn vars<'a>(pairs: &'a [(&'a str, &'a str)]) -> impl Fn(&str) -> Option<String> + 'a {
        let map: HashMap<&str, &str> = pairs.iter().copied().collect();
        move |k| map.get(k).map(|v| v.to_string())
    }

    #[test]
    fn config_needs_a_bucket_and_credentials() {
        assert_eq!(S3Config::from_vars(vars(&[])).unwrap(), None);
        assert!(S3Config::from_vars(vars(&[("IRONDRIVE_BACKUP_S3_BUCKET", "b")])).is_err());

        let config = S3Config::from_vars(vars(&[
            ("IRONDRIVE_BACKUP_S3_BUCKET", "backups"),
            ("IRONDRIVE_BACKUP_S3_ENDPOINT", "s3.example.test/"),
            ("IRONDRIVE_BACKUP_S3_PREFIX", "/irondrive/prod/"),
            ("IRONDRIVE_BACKUP_S3_ACCESS_KEY_ID", "id"),
            ("IRONDRIVE_BACKUP_S3_SECRET_ACCESS_KEY", "secret"),
        ]))
        .unwrap()
        .unwrap();
        assert_eq!(config.region, "us-east-1");
        assert_eq!(config.prefix.as_deref(), Some("irondrive/prod"));
        assert_eq!(
            config.endpoint,
            Some(Endpoint {
                https: true,
                host: "s3.example.test".into(),
                base_path: String::new()
            })
        );
        assert_eq!(config.key("a.db.enc"), "irondrive/prod/a.db.enc");
        assert_eq!(
            config.describe(),
            "s3://backups/irondrive/prod/ on s3.example.test"
        );
        assert!(!format!("{config:?}").contains("secret\""));
    }

    #[test]
    fn plain_http_endpoints_need_opting_in() {
        let base = [
            ("IRONDRIVE_BACKUP_S3_BUCKET", "b"),
            ("IRONDRIVE_BACKUP_S3_ENDPOINT", "http://minio:9000"),
            ("IRONDRIVE_BACKUP_S3_ACCESS_KEY_ID", "id"),
            ("IRONDRIVE_BACKUP_S3_SECRET_ACCESS_KEY", "secret"),
        ];
        assert!(S3Config::from_vars(vars(&base)).is_err());
        let mut allowed = base.to_vec();
        allowed.push(("IRONDRIVE_BACKUP_S3_ALLOW_HTTP", "true"));
        let config = S3Config::from_vars(vars(&allowed)).unwrap().unwrap();
        let endpoint = config.endpoint.clone().unwrap();
        assert!(!endpoint.https);
        assert_eq!(endpoint.host, "minio:9000");
        assert_eq!(
            config.location(),
            ("http://minio:9000".into(), "minio:9000".into(), "/b".into())
        );

        let mut bad = allowed.clone();
        bad.push(("IRONDRIVE_BACKUP_S3_ALLOW_HTTP", "yes please"));
        assert!(S3Config::from_vars(vars(&bad)).is_err());
        assert!(Endpoint::parse("ftp://x", true).is_err());
        assert!(Endpoint::parse("https://", true).is_err());
        assert_eq!(
            Endpoint::parse("https://example.test/s3/", false)
                .unwrap()
                .base_path,
            "/s3"
        );
    }

    #[test]
    fn aws_addressing() {
        let mut config = S3Config {
            bucket: "examplebucket".into(),
            endpoint: None,
            region: "eu-west-1".into(),
            prefix: None,
            access_key_id: "id".into(),
            secret_access_key: "secret".into(),
        };
        assert_eq!(
            config.location().1,
            "examplebucket.s3.eu-west-1.amazonaws.com"
        );
        config.bucket = "with.dots".into();
        assert_eq!(
            config.location(),
            (
                "https://s3.eu-west-1.amazonaws.com".into(),
                "s3.eu-west-1.amazonaws.com".into(),
                "/with.dots".into()
            )
        );
    }

    /// The "GET Bucket (List Objects)" example from the AWS Signature
    /// Version 4 documentation for S3.
    #[test]
    fn signature_matches_the_aws_example() {
        let secret: String = ["wJalrXUtnFEMI", "K7MDENG", "bPxRfiCYEXAMPLEKEY"].join("/");
        let headers = sign(
            &Signing {
                method: "GET",
                host: "examplebucket.s3.amazonaws.com",
                canonical_uri: "/",
                canonical_query: &canonical_query(&[("prefix", "J"), ("max-keys", "2")]),
                payload_sha256: EMPTY_SHA256,
                region: "us-east-1",
                access_key_id: "AKIAIOSFODNN7EXAMPLE",
                secret_access_key: &secret,
            },
            DateTime::parse_from_rfc3339("2013-05-24T00:00:00Z")
                .unwrap()
                .with_timezone(&Utc),
        );
        let auth = &headers
            .iter()
            .find(|(k, _)| k == "authorization")
            .unwrap()
            .1;
        assert_eq!(
            auth,
            "AWS4-HMAC-SHA256 Credential=AKIAIOSFODNN7EXAMPLE/20130524/us-east-1/s3/aws4_request, \
             SignedHeaders=host;x-amz-content-sha256;x-amz-date, \
             Signature=34b48302e7b5fa45bde8084f4b7868a86f0a534bc59db6670ed5711ef69dc6f7"
        );
    }

    #[test]
    fn encoding() {
        assert_eq!(uri_encode("a b/c~d", false), "a%20b/c~d");
        assert_eq!(uri_encode("a/b", true), "a%2Fb");
        assert_eq!(
            canonical_query(&[("prefix", "x/"), ("list-type", "2"), ("delimiter", "/")]),
            "delimiter=%2F&list-type=2&prefix=x%2F"
        );
    }

    #[test]
    fn list_responses() {
        let xml = r#"<?xml version="1.0" encoding="UTF-8"?>
<ListBucketResult xmlns="http://s3.amazonaws.com/doc/2006-03-01/">
  <Name>b</Name><Prefix>p/</Prefix><KeyCount>2</KeyCount>
  <IsTruncated>true</IsTruncated>
  <NextContinuationToken>1ueGcxLPRx1Tr/XYExHnhbYLgveDs2J/wm36Hy4vbOwM=</NextContinuationToken>
  <Contents><Key>p/irondrive-20260101-000000.db.enc</Key><Size>10</Size></Contents>
  <Contents><Key>p/a &amp; b</Key><Size>1</Size></Contents>
  <CommonPrefixes><Prefix>p/old/</Prefix></CommonPrefixes>
</ListBucketResult>"#;
        let page = parse_list(xml);
        assert_eq!(
            page.keys,
            vec!["p/irondrive-20260101-000000.db.enc", "p/a & b"]
        );
        assert_eq!(
            page.next_token.as_deref(),
            Some("1ueGcxLPRx1Tr/XYExHnhbYLgveDs2J/wm36Hy4vbOwM=")
        );
        let last = parse_list("<IsTruncated>false</IsTruncated><Key>x</Key>");
        assert_eq!(last.next_token, None);
        assert_eq!(xml_unescape("&lt;&#65;&#x42;&bogus;&"), "<AB&bogus;&");
    }
}
