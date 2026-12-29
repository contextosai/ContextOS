//! The Tower UI, served by towerd at `/tower/`.
//!
//! The UI is a React application built in `tower/` (`npm run build`), and
//! `[tower] dir` points at its build output. The files are read into memory once at
//! startup, so requests never touch the filesystem and no request path can name a file
//! outside the build.
//!
//! The UI holds no data and grants nothing: every view is a call to towerd's API
//! under the signed-in person's own credentials and roles. Tokens live in the tab's
//! session storage only.
//!
//! Pages carry a restrictive Content-Security-Policy: scripts, styles and connections
//! from this origin only, no inline script, no framing; and `nosniff` and `no-store`.
//!
//! Text is compressed once, at startup, and sent so to browsers that accept gzip. The build
//! holds no secrets and no request can change it, so its compressed size tells nobody anything.

use std::collections::HashMap;
use std::io::Write as _;
use std::path::Path;
use std::sync::Arc;

use axum::Router;
use axum::body::Bytes;
use axum::extract::{self, State};
use axum::http::{HeaderMap, HeaderValue, StatusCode, header};
use axum::response::{IntoResponse, Redirect, Response};
use axum::routing::get;

const CSP: &str = "default-src 'none'; script-src 'self'; style-src 'self'; img-src 'self' data:; \
                   connect-src 'self'; font-src 'self'; manifest-src 'self'; base-uri 'none'; \
                   form-action 'none'; frame-ancestors 'none'";

/// A console build larger than this is refused at startup.
const MAX_BYTES: u64 = 32 * 1024 * 1024;
const MAX_FILES: usize = 512;

/// The console's built files, by path relative to the build directory.
#[derive(Debug)]
pub struct Console {
    files: HashMap<String, File>,
}

#[derive(Debug)]
struct File {
    kind: &'static str,
    body: Bytes,
    /// The body compressed, where that makes it smaller.
    gzip: Option<Bytes>,
}

impl File {
    fn new(kind: &'static str, body: Vec<u8>) -> Self {
        // Images and fonts are compressed already.
        let text = !matches!(kind, "image/png" | "image/x-icon" | "font/woff2");
        let gzip = text.then(|| gzip(&body)).flatten().filter(|z| z.len() < body.len());
        Self {
            kind,
            body: body.into(),
            gzip: gzip.map(Bytes::from),
        }
    }
}

fn gzip(body: &[u8]) -> Option<Vec<u8>> {
    let mut encoder = flate2::write::GzEncoder::new(Vec::new(), flate2::Compression::best());
    encoder.write_all(body).ok()?;
    encoder.finish().ok()
}

/// Whether the request takes gzip: named, or covered by `*`, and not refused with `q=0`.
fn accepts_gzip(headers: &HeaderMap) -> bool {
    let mut any = false;
    for value in headers.get_all(header::ACCEPT_ENCODING) {
        for item in value.to_str().unwrap_or_default().split(',') {
            let (coding, params) = item.split_once(';').unwrap_or((item, ""));
            let quality = params.trim().strip_prefix("q=").map_or(Ok(1.0), str::parse::<f32>);
            let wanted = quality.is_ok_and(|q| q > 0.0);
            match coding.trim() {
                c if c.eq_ignore_ascii_case("gzip") => return wanted,
                "*" => any = wanted,
                _ => {}
            }
        }
    }
    any
}

fn content_type(path: &str) -> Option<&'static str> {
    Some(match path.rsplit_once('.')?.1 {
        "html" => "text/html; charset=utf-8",
        "js" | "mjs" => "text/javascript; charset=utf-8",
        "css" => "text/css; charset=utf-8",
        "svg" => "image/svg+xml",
        "png" => "image/png",
        "ico" => "image/x-icon",
        "woff2" => "font/woff2",
        "json" | "map" => "application/json",
        "txt" => "text/plain; charset=utf-8",
        "webmanifest" => "application/manifest+json",
        _ => return None,
    })
}

impl Console {
    /// Reads a console build. Fails without `index.html`, past the size limits, or on
    /// a file type it would not know how to serve.
    pub fn load(dir: &Path) -> Result<Self, String> {
        let mut files = HashMap::new();
        let mut total = 0;
        let mut pending = vec![dir.to_path_buf()];
        while let Some(current) = pending.pop() {
            let entries = std::fs::read_dir(&current).map_err(|e| format!("[tower] dir {}: {e}", current.display()))?;
            for entry in entries {
                let entry = entry.map_err(|e| format!("[tower] dir: {e}"))?;
                let path = entry.path();
                let kind = entry.file_type().map_err(|e| format!("[tower] dir: {e}"))?;
                if kind.is_dir() {
                    pending.push(path);
                    continue;
                }
                if !kind.is_file() {
                    return Err(format!("[tower] dir holds a non-regular file: {}", path.display()));
                }
                let relative = path
                    .strip_prefix(dir)
                    .ok()
                    .and_then(Path::to_str)
                    .map(|p| p.replace('\\', "/"))
                    .ok_or_else(|| format!("[tower] dir holds an unusable path: {}", path.display()))?;
                let kind = content_type(&relative)
                    .ok_or_else(|| format!("[tower] dir holds a file of unknown type: {relative}"))?;
                let body = std::fs::read(&path).map_err(|e| format!("[tower] {relative}: {e}"))?;
                total += body.len() as u64;
                if total > MAX_BYTES || files.len() >= MAX_FILES {
                    return Err("[tower] dir is too large for a console build".into());
                }
                files.insert(relative, File::new(kind, body));
            }
        }
        if !files.contains_key("index.html") {
            return Err(format!(
                "[tower] dir {} has no index.html (run `npm run build` in tower/)",
                dir.display()
            ));
        }
        Ok(Self { files })
    }

    /// The console's paths, for tests.
    pub fn paths(&self) -> impl Iterator<Item = &str> {
        self.files.keys().map(String::as_str)
    }

    /// Whether `path` can only mean a file: it has an extension and lies at the top or
    /// in one of the build's folders. Elsewhere a dot belongs to a name in a
    /// client-side route, such as the agent `refund.bot`.
    fn names_a_file(&self, path: &str) -> bool {
        let (folder, name) = path.rsplit_once('/').unwrap_or(("", path));
        let top = folder.split('/').next().unwrap_or_default();
        name.contains('.')
            && (top.is_empty()
                || top.starts_with('.')
                || self
                    .files
                    .keys()
                    .any(|f| f.split_once('/').is_some_and(|(t, _)| t == top)))
    }

    /// A built file; any path that does not name a file is a client-side route and gets
    /// the application page.
    fn serve(&self, path: &str, request: &HeaderMap) -> Response {
        let found = self.files.get(path).or_else(|| {
            (!self.names_a_file(path))
                .then(|| self.files.get("index.html"))
                .flatten()
        });
        let Some(file) = found else {
            return StatusCode::NOT_FOUND.into_response();
        };
        let compressed = file.gzip.as_ref().filter(|_| accepts_gzip(request));
        let mut response = compressed.unwrap_or(&file.body).clone().into_response();
        let headers = response.headers_mut();
        headers.insert(header::CONTENT_TYPE, HeaderValue::from_static(file.kind));
        if compressed.is_some() {
            headers.insert(header::CONTENT_ENCODING, HeaderValue::from_static("gzip"));
        }
        if file.gzip.is_some() {
            headers.insert(header::VARY, HeaderValue::from_static("accept-encoding"));
        }
        headers.insert(header::CONTENT_SECURITY_POLICY, HeaderValue::from_static(CSP));
        headers.insert(header::X_FRAME_OPTIONS, HeaderValue::from_static("DENY"));
        headers.insert(header::X_CONTENT_TYPE_OPTIONS, HeaderValue::from_static("nosniff"));
        // Set here too, not only by the API router's layers, so the console carries them
        // however it is mounted.
        headers.insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
        headers.insert(header::REFERRER_POLICY, HeaderValue::from_static("no-referrer"));
        headers.insert("cross-origin-opener-policy", HeaderValue::from_static("same-origin"));
        headers.insert("cross-origin-resource-policy", HeaderValue::from_static("same-origin"));
        headers.insert(
            "permissions-policy",
            HeaderValue::from_static("camera=(), microphone=(), geolocation=(), payment=(), usb=()"),
        );
        response
    }
}

/// The UI's routes, merged into the API router when `[tower] dir` is set.
pub fn routes<S>(console: Arc<Console>) -> Router<S>
where
    S: Clone + Send + Sync + 'static,
{
    Router::new()
        .route("/tower", get(|| async { Redirect::permanent("/tower/") }))
        .route(
            "/tower/",
            get(|State(console): State<Arc<Console>>, headers: HeaderMap| async move {
                console.serve("index.html", &headers)
            }),
        )
        .route(
            "/tower/{*path}",
            get(
                |State(console): State<Arc<Console>>,
                 extract::Path(path): extract::Path<String>,
                 headers: HeaderMap| async move { console.serve(&path, &headers) },
            ),
        )
        .with_state(console)
}
