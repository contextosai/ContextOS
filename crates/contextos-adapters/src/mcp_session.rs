//! Session-based MCP upstreams: Streamable HTTP as protocol versions `2025-03-26` to
//! `2025-11-25` define it, which most deployed servers speak.
//!
//! Before its first call the adapter opens a session: `initialize` (no client
//! capabilities, so the server sends no requests back), the version the server answers
//! with, the `Mcp-Session-Id` it assigns, then `notifications/initialized`. Every later
//! request carries both headers. Sessions are kept per credential, since capabilities
//! may call one server with different credentials.
//!
//! A session can end on the server's side (a restart, an idle timeout), after which the
//! server answers 404 to it. What that means for a call depends on what the call does:
//!
//! - A read-only call answered 404 gets a new session and is sent once more.
//! - An effectful call is never sent twice. Before one, a session idle for
//!   [`IDLE_CHECK`] or longer is checked with `ping` and replaced if it has ended. An
//!   effectful call answered 404 all the same is mapped like any other client error
//!   (unknown, unless its manifest lists 404), and the next call opens a new session.
//!
//! A failed handshake means the tool request was never sent: not dispatched. Sessions
//! are bound to one server, so a session adapter has no fallback endpoints; put
//! replicas behind a load balancer with session affinity.

use std::collections::HashMap;
use std::time::{Duration, Instant};

use reqwest::header::{ACCEPT, CONTENT_TYPE, HeaderMap, HeaderValue};
use serde_json::{Value, json};
use sha2::{Digest, Sha256};

use crate::transport::{Credential, Exchange, send};

/// Versions a session may use, newest first; `initialize` asks for the first.
pub const SESSION_VERSIONS: [&str; 3] = ["2025-11-25", "2025-06-18", "2025-03-26"];
/// A session idle this long is checked before an effectful call.
pub const IDLE_CHECK: Duration = Duration::from_secs(30);
const HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(10);

#[derive(Debug, Clone)]
struct Session {
    id: Option<String>,
    version: String,
    last_used: Instant,
}

/// Open sessions with one server.
#[derive(Debug)]
pub(crate) struct Sessions {
    url: url::Url,
    client: reqwest::Client,
    client_name: String,
    max_bytes: usize,
    open: tokio::sync::Mutex<HashMap<String, Session>>,
    /// Idle time after which a session is checked before an effectful call.
    pub(crate) idle_check: Duration,
    /// Ids of the adapter's own handshake and ping requests.
    next_id: std::sync::atomic::AtomicU64,
}

fn key(credential: Option<&Credential>) -> String {
    credential
        .and_then(Credential::header)
        .map(|(name, value)| {
            let mut h = Sha256::new();
            h.update(name.as_str());
            h.update([0]);
            h.update(value.as_bytes());
            hex::encode(h.finalize())
        })
        .unwrap_or_default()
}

impl Sessions {
    pub(crate) fn new(url: url::Url, client: reqwest::Client, client_name: String, max_bytes: usize) -> Self {
        Self {
            url,
            client,
            client_name,
            max_bytes,
            open: tokio::sync::Mutex::default(),
            idle_check: IDLE_CHECK,
            next_id: std::sync::atomic::AtomicU64::new(1),
        }
    }

    fn id(&self) -> u64 {
        self.next_id.fetch_add(1, std::sync::atomic::Ordering::Relaxed)
    }

    fn post(&self, credential: Option<&Credential>, headers: &HeaderMap, body: &Value) -> reqwest::RequestBuilder {
        // Set, not appended: a server refuses a request with two content types.
        let mut headers = headers.clone();
        headers.insert(ACCEPT, HeaderValue::from_static("application/json, text/event-stream"));
        headers.insert(CONTENT_TYPE, HeaderValue::from_static("application/json"));
        // Inserted, not appended: the governance headers may already carry it.
        if let Some((name, value)) = credential.and_then(Credential::header) {
            headers.insert(name, value);
        }
        self.client.post(self.url.clone()).headers(headers).json(body)
    }

    fn with_session(headers: &HeaderMap, session: &Session) -> HeaderMap {
        let mut headers = headers.clone();
        if let Ok(v) = HeaderValue::from_str(&session.version) {
            headers.insert("mcp-protocol-version", v);
        }
        headers.remove("mcp-session-id");
        if let Some(id) = session.id.as_deref().and_then(|id| HeaderValue::from_str(id).ok()) {
            headers.insert("mcp-session-id", id);
        }
        headers
    }

    /// Opens a session: `None` when the handshake failed.
    async fn handshake(&self, credential: Option<&Credential>) -> Option<Session> {
        let id = format!("contextos-init-{}", self.id());
        let message = json!({"jsonrpc": "2.0", "id": id, "method": "initialize", "params": {
            "protocolVersion": SESSION_VERSIONS[0], "capabilities": {},
            "clientInfo": {"name": self.client_name, "version": env!("CARGO_PKG_VERSION")}}});
        let Exchange::Response {
            status: 200,
            content_type,
            body,
            session,
        } = send(
            self.post(credential, &HeaderMap::new(), &message),
            HANDSHAKE_TIMEOUT,
            self.max_bytes,
        )
        .await
        else {
            tracing::warn!(server = %self.url, "MCP initialize failed");
            return None;
        };
        let response = crate::mcp::rpc_response(&content_type, &body, &id, self.max_bytes)?;
        let version = response["result"]["protocolVersion"].as_str()?;
        if !SESSION_VERSIONS.contains(&version) {
            tracing::warn!(server = %self.url, version, "MCP server answered an unsupported protocol version");
            return None;
        }
        let opened = Session {
            id: session,
            version: version.to_owned(),
            last_used: Instant::now(),
        };
        let initialized = json!({"jsonrpc": "2.0", "method": "notifications/initialized"});
        let request = self.post(
            credential,
            &Self::with_session(&HeaderMap::new(), &opened),
            &initialized,
        );
        if let Exchange::Response { status: 200..=299, .. } = send(request, HANDSHAKE_TIMEOUT, self.max_bytes).await {
            Some(opened)
        } else {
            tracing::warn!(server = %self.url, "MCP notifications/initialized was not accepted");
            None
        }
    }

    /// The session for `credential`, opened when there is none.
    async fn session(&self, credential: Option<&Credential>, fresh: bool) -> Option<Session> {
        let k = key(credential);
        let mut open = self.open.lock().await;
        if !fresh && let Some(s) = open.get(&k) {
            return Some(s.clone());
        }
        let s = self.handshake(credential).await?;
        open.insert(k, s.clone());
        Some(s)
    }

    async fn forget(&self, credential: Option<&Credential>, ended: &Session) {
        let mut open = self.open.lock().await;
        let k = key(credential);
        if open.get(&k).is_some_and(|s| s.id == ended.id) {
            open.remove(&k);
        }
    }

    async fn touch(&self, credential: Option<&Credential>, used: &Session) {
        if let Some(s) = self.open.lock().await.get_mut(&key(credential))
            && s.id == used.id
        {
            s.last_used = Instant::now();
        }
    }

    /// Whether an idle session still answers `ping` (a 404 means it has ended).
    async fn alive(&self, credential: Option<&Credential>, session: &Session) -> bool {
        let id = format!("contextos-ping-{}", self.id());
        let ping = json!({"jsonrpc": "2.0", "id": id, "method": "ping"});
        let request = self.post(credential, &Self::with_session(&HeaderMap::new(), session), &ping);
        !matches!(
            send(request, HANDSHAKE_TIMEOUT, self.max_bytes).await,
            Exchange::Response { status: 404, .. }
        )
    }

    /// Sends one JSON-RPC message in a session (see the module documentation).
    pub(crate) async fn send(
        &self,
        credential: Option<&Credential>,
        headers: &HeaderMap,
        body: &Value,
        timeout: Duration,
        read_only: bool,
    ) -> Exchange {
        let Some(mut session) = self.session(credential, false).await else {
            return Exchange::NotSent;
        };
        if !read_only && session.last_used.elapsed() >= self.idle_check && !self.alive(credential, &session).await {
            self.forget(credential, &session).await;
            let Some(renewed) = self.session(credential, true).await else {
                return Exchange::NotSent;
            };
            session = renewed;
        }
        let request = self.post(credential, &Self::with_session(headers, &session), body);
        let mut exchange = send(request, timeout, self.max_bytes).await;
        if matches!(exchange, Exchange::Response { status: 404, .. }) && session.id.is_some() {
            self.forget(credential, &session).await;
            if !read_only {
                return exchange;
            }
            let Some(renewed) = self.session(credential, true).await else {
                return Exchange::NotSent;
            };
            session = renewed;
            let request = self.post(credential, &Self::with_session(headers, &session), body);
            exchange = send(request, timeout, self.max_bytes).await;
        }
        if matches!(exchange, Exchange::Response { status: 200..=299, .. }) {
            self.touch(credential, &session).await;
        }
        exchange
    }
}
