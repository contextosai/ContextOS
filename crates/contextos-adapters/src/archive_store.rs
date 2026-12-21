//! Where sealed audit segments are written: a directory (a mounted volume) or an S3
//! bucket (AWS, or any store speaking the S3 API), with Object Lock retention when set.
//! Objects are read back ([`Destination::get`], [`Destination::list`]) before the store
//! drops what they hold.
//!
//! S3 requests are signed with AWS Signature Version 4
//! (<https://docs.aws.amazon.com/AmazonS3/latest/API/sig-v4-authenticating-requests.html>)
//! and carry `x-amz-checksum-sha256`, so the store rejects a body changed in transit.
//! With `object_lock_days`, each object is written in compliance mode until that many
//! days after sealing: nobody, the bucket's owner included, can delete or overwrite it
//! before then. That is the archive's anchor outside the runtime.

use std::fmt::Write as _;
use std::path::PathBuf;
use std::time::Duration;

use base64::Engine as _;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

#[derive(Debug, Clone, Deserialize, Serialize, schemars::JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct S3Config {
    pub bucket: String,
    pub region: String,
    /// For S3-compatible stores (path-style requests); unset for AWS.
    #[serde(default)]
    pub endpoint: Option<String>,
    #[serde(default = "default_key_env")]
    pub access_key_id_env: String,
    #[serde(default = "default_secret_env")]
    pub secret_access_key_env: String,
    /// For temporary credentials.
    #[serde(default)]
    pub session_token_env: Option<String>,
    /// Write each object in Object Lock compliance mode for this many days.
    #[serde(default)]
    pub object_lock_days: Option<u32>,
}

fn default_key_env() -> String {
    "AWS_ACCESS_KEY_ID".into()
}
fn default_secret_env() -> String {
    "AWS_SECRET_ACCESS_KEY".into()
}

/// Credentials for signing.
#[derive(Clone)]
pub struct Credentials {
    pub access_key_id: String,
    pub secret_access_key: String,
    pub session_token: Option<String>,
}

impl std::fmt::Debug for Credentials {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Credentials")
            .field("access_key_id", &self.access_key_id)
            .finish_non_exhaustive()
    }
}

fn hex_sha256(bytes: &[u8]) -> String {
    hex::encode(Sha256::digest(bytes))
}

fn hmac(key: &[u8], message: &str) -> Vec<u8> {
    ring::hmac::sign(&ring::hmac::Key::new(ring::hmac::HMAC_SHA256, key), message.as_bytes())
        .as_ref()
        .to_vec()
}

/// Percent-encodes a path as S3 expects (RFC 3986 unreserved kept, `/` kept).
fn uri_encode_path(path: &str) -> String {
    let mut out = String::with_capacity(path.len());
    for b in path.bytes() {
        if b.is_ascii_alphanumeric() || b"-._~/".contains(&b) {
            out.push(b as char);
        } else {
            let _ = write!(out, "%{b:02X}");
        }
    }
    out
}

/// The `Authorization` header for a request: `amz_date` is `YYYYMMDDTHHMMSSZ`,
/// `headers` the lowercase names and trimmed values to sign (host included),
/// `payload_hash` the hex SHA-256 of the body.
#[must_use]
pub fn authorization(
    credentials: &Credentials,
    region: &str,
    method: &str,
    path: &str,
    headers: &[(String, String)],
    payload_hash: &str,
    amz_date: &str,
) -> String {
    authorization_with_query(credentials, region, method, path, "", headers, payload_hash, amz_date)
}

/// As [`authorization`], for a request with `query`: the canonical query string
/// (names sorted, names and values percent-encoded).
#[must_use]
#[allow(clippy::too_many_arguments)]
pub fn authorization_with_query(
    credentials: &Credentials,
    region: &str,
    method: &str,
    path: &str,
    query: &str,
    headers: &[(String, String)],
    payload_hash: &str,
    amz_date: &str,
) -> String {
    let mut headers: Vec<&(String, String)> = headers.iter().collect();
    headers.sort_by(|a, b| a.0.cmp(&b.0));
    let mut canonical_headers = String::new();
    for (k, v) in &headers {
        let _ = writeln!(canonical_headers, "{k}:{}", v.trim());
    }
    let signed_headers = headers.iter().map(|(k, _)| k.as_str()).collect::<Vec<_>>().join(";");
    let canonical = format!(
        "{method}\n{}\n{query}\n{canonical_headers}\n{signed_headers}\n{payload_hash}",
        uri_encode_path(path)
    );
    let date = &amz_date[..8];
    let scope = format!("{date}/{region}/s3/aws4_request");
    let to_sign = format!(
        "AWS4-HMAC-SHA256\n{amz_date}\n{scope}\n{}",
        hex_sha256(canonical.as_bytes())
    );
    let mut key = hmac(format!("AWS4{}", credentials.secret_access_key).as_bytes(), date);
    for part in [region, "s3", "aws4_request"] {
        key = hmac(&key, part);
    }
    let signature = hex::encode(hmac(&key, &to_sign));
    format!(
        "AWS4-HMAC-SHA256 Credential={}/{scope}, SignedHeaders={signed_headers}, Signature={signature}",
        credentials.access_key_id
    )
}

/// Percent-encodes a query-string value (RFC 3986 unreserved kept, `/` encoded).
fn uri_encode_value(value: &str) -> String {
    uri_encode_path(value).replace('/', "%2F")
}

/// `YYYYMMDDTHHMMSSZ` for unix microseconds.
fn amz_date(micros: i64) -> String {
    let iso = contextos_contract::validation::format_unix_micros(micros);
    // 2026-12-21T10:11:12.000000Z -> 20261221T101112Z
    let digits: String = iso[..19].chars().filter(char::is_ascii_digit).collect();
    format!("{}T{}Z", &digits[..8], &digits[8..])
}

/// An object read back.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Stored {
    pub bytes: Vec<u8>,
    /// `x-amz-object-lock-mode` (S3).
    pub lock_mode: Option<String>,
    /// `x-amz-object-lock-retain-until-date` (S3), RFC 3339.
    pub retain_until: Option<String>,
}

/// A destination for sealed segments.
// One per process; boxing the S3 variant would buy nothing.
#[allow(clippy::large_enum_variant)]
#[derive(Debug)]
pub enum Destination {
    Directory(PathBuf),
    S3 {
        config: S3Config,
        credentials: Credentials,
        client: reqwest::Client,
    },
}

impl Destination {
    /// Writes `bytes` as object `name` (a relative path); `now_us` dates the request
    /// and the retention. Writing the same object again with the same bytes succeeds.
    pub async fn put(&self, name: &str, bytes: Vec<u8>, content_type: &str, now_us: i64) -> Result<(), String> {
        match self {
            Self::Directory(root) => {
                let path = root.join(name);
                if let Some(parent) = path.parent() {
                    tokio::fs::create_dir_all(parent).await.map_err(|e| e.to_string())?;
                }
                // Written aside, then renamed: a reader never sees half a segment.
                let partial = path.with_extension("partial");
                tokio::fs::write(&partial, &bytes).await.map_err(|e| e.to_string())?;
                let file = tokio::fs::File::open(&partial).await.map_err(|e| e.to_string())?;
                file.sync_all().await.map_err(|e| e.to_string())?;
                tokio::fs::rename(&partial, &path).await.map_err(|e| e.to_string())
            }
            Self::S3 { config, .. } => {
                let mut headers = vec![("content-type".to_owned(), content_type.to_owned())];
                if let Some(days) = config.object_lock_days {
                    let until = now_us + i64::from(days) * 86_400_000_000;
                    let until = contextos_contract::validation::format_unix_micros(until);
                    headers.push(("x-amz-object-lock-mode".into(), "COMPLIANCE".into()));
                    headers.push((
                        "x-amz-object-lock-retain-until-date".into(),
                        format!("{}Z", &until[..19]),
                    ));
                }
                self.s3_request("PUT", name, "", headers, bytes, now_us)
                    .await
                    .map(|_| ())
            }
        }
    }

    /// Reads object `name` back, with the Object Lock retention it holds when the
    /// destination is an S3 bucket.
    pub async fn get(&self, name: &str, now_us: i64) -> Result<Stored, String> {
        match self {
            Self::Directory(root) => Ok(Stored {
                bytes: tokio::fs::read(root.join(name))
                    .await
                    .map_err(|e| format!("{name}: {e}"))?,
                lock_mode: None,
                retain_until: None,
            }),
            Self::S3 { .. } => {
                let (headers, bytes) = self.s3_request("GET", name, "", Vec::new(), Vec::new(), now_us).await?;
                let header = |k: &str| headers.get(k).and_then(|v| v.to_str().ok()).map(str::to_owned);
                Ok(Stored {
                    bytes,
                    lock_mode: header("x-amz-object-lock-mode"),
                    retain_until: header("x-amz-object-lock-retain-until-date"),
                })
            }
        }
    }

    /// The names of the objects that start with `prefix` (at most 1000, sorted).
    pub async fn list(&self, prefix: &str, now_us: i64) -> Result<Vec<String>, String> {
        let mut names = match self {
            Self::Directory(root) => {
                let (dir, start) = prefix.rsplit_once('/').unwrap_or(("", prefix));
                let mut names = Vec::new();
                let mut entries = match tokio::fs::read_dir(root.join(dir)).await {
                    Ok(entries) => entries,
                    Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(names),
                    Err(e) => return Err(format!("{dir}: {e}")),
                };
                while let Some(entry) = entries.next_entry().await.map_err(|e| e.to_string())? {
                    let file = entry.file_name().to_string_lossy().into_owned();
                    if file.starts_with(start) && !file.ends_with(".partial") {
                        names.push(if dir.is_empty() { file } else { format!("{dir}/{file}") });
                    }
                }
                names
            }
            Self::S3 { .. } => {
                let query = format!("list-type=2&max-keys=1000&prefix={}", uri_encode_value(prefix));
                let (_, body) = self
                    .s3_request("GET", "", &query, Vec::new(), Vec::new(), now_us)
                    .await?;
                let text = String::from_utf8_lossy(&body);
                text.split("<Key>")
                    .skip(1)
                    .filter_map(|rest| rest.split_once("</Key>").map(|(key, _)| key.replace("&amp;", "&")))
                    .collect()
            }
        };
        names.sort();
        Ok(names)
    }

    /// Whether objects are written under Object Lock retention.
    #[must_use]
    pub fn locks_objects(&self) -> bool {
        matches!(self, Self::S3 { config, .. } if config.object_lock_days.is_some())
    }

    /// Sends one signed S3 request for object `name` (empty: the bucket); returns the
    /// response headers and body of a success.
    async fn s3_request(
        &self,
        method: &str,
        name: &str,
        query: &str,
        extra: Vec<(String, String)>,
        bytes: Vec<u8>,
        now_us: i64,
    ) -> Result<(reqwest::header::HeaderMap, Vec<u8>), String> {
        let Self::S3 {
            config,
            credentials,
            client,
        } = self
        else {
            return Err("not an S3 destination".into());
        };
        let (base, host, path) = if let Some(endpoint) = &config.endpoint {
            let endpoint = endpoint.trim_end_matches('/');
            let host = endpoint.split("://").nth(1).unwrap_or(endpoint).to_owned();
            (endpoint.to_owned(), host, format!("/{}/{name}", config.bucket))
        } else {
            let host = format!("{}.s3.{}.amazonaws.com", config.bucket, config.region);
            (format!("https://{host}"), host, format!("/{name}"))
        };
        let date = amz_date(now_us);
        let payload_hash = hex_sha256(&bytes);
        let mut headers = vec![
            ("host".to_owned(), host),
            ("x-amz-content-sha256".to_owned(), payload_hash.clone()),
            ("x-amz-date".to_owned(), date.clone()),
        ];
        if method == "PUT" {
            let checksum = base64::engine::general_purpose::STANDARD.encode(Sha256::digest(&bytes));
            headers.push(("x-amz-checksum-sha256".to_owned(), checksum));
        }
        headers.extend(extra);
        if let Some(token) = &credentials.session_token {
            headers.push(("x-amz-security-token".into(), token.clone()));
        }
        let auth = authorization_with_query(
            credentials,
            &config.region,
            method,
            &path,
            query,
            &headers,
            &payload_hash,
            &date,
        );
        let mut url = format!("{base}{}", uri_encode_path(&path));
        if !query.is_empty() {
            url = format!("{url}?{query}");
        }
        let method = reqwest::Method::from_bytes(method.as_bytes()).map_err(|e| e.to_string())?;
        let mut request = client.request(method, url);
        for (k, v) in headers.iter().filter(|(k, _)| k != "host") {
            request = request.header(k.as_str(), v.as_str());
        }
        let response = request
            .header("authorization", auth)
            .body(bytes)
            .send()
            .await
            .map_err(|e| e.to_string())?;
        let status = response.status();
        let headers = response.headers().clone();
        let body = response.bytes().await.map_err(|e| e.to_string())?.to_vec();
        if status.is_success() {
            Ok((headers, body))
        } else {
            Err(format!(
                "S3 answered {status}: {}",
                String::from_utf8_lossy(&body).chars().take(300).collect::<String>()
            ))
        }
    }

    /// An S3 destination with credentials read through `env`.
    pub fn s3(config: S3Config, env: &dyn Fn(&str) -> Option<String>, development: bool) -> Result<Self, String> {
        let read = |var: &str| {
            env(var)
                .filter(|v| !v.is_empty())
                .ok_or_else(|| format!("audit_archive: {var} is not set"))
        };
        let credentials = Credentials {
            access_key_id: read(&config.access_key_id_env)?,
            secret_access_key: read(&config.secret_access_key_env)?,
            session_token: config.session_token_env.as_deref().map(read).transpose()?,
        };
        let client = crate::tls::builder()
            .https_only(!development)
            .redirect(reqwest::redirect::Policy::none())
            .timeout(Duration::from_secs(60))
            .build()
            .map_err(|e| e.to_string())?;
        Ok(Self::S3 {
            config,
            credentials,
            client,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The "GET Object" example of AWS's Signature Version 4 documentation for S3.
    #[test]
    fn signs_like_the_aws_example() {
        let credentials = Credentials {
            access_key_id: "AKIAIOSFODNN7EXAMPLE".into(),
            secret_access_key: "wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY".into(),
            session_token: None,
        };
        let empty = "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855";
        let headers = vec![
            ("host".to_owned(), "examplebucket.s3.amazonaws.com".to_owned()),
            ("range".to_owned(), "bytes=0-9".to_owned()),
            ("x-amz-content-sha256".to_owned(), empty.to_owned()),
            ("x-amz-date".to_owned(), "20130524T000000Z".to_owned()),
        ];
        let auth = authorization(
            &credentials,
            "us-east-1",
            "GET",
            "/test.txt",
            &headers,
            empty,
            "20130524T000000Z",
        );
        assert_eq!(
            auth,
            "AWS4-HMAC-SHA256 Credential=AKIAIOSFODNN7EXAMPLE/20130524/us-east-1/s3/aws4_request, \
             SignedHeaders=host;range;x-amz-content-sha256;x-amz-date, \
             Signature=f0e8bdb87c964420e857bd35b5d6ed310bd44f0170aba48dd91039c6036bdb41"
        );
        assert_eq!(amz_date(1_369_353_600_000_000), "20130524T000000Z");
        assert_eq!(uri_encode_path("/a b/c+d"), "/a%20b/c%2Bd");
    }
}
