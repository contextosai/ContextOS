//! The service's wire protocol, version 1: one request and one response per
//! connection, each a frame of a 4-byte big-endian length and that many bytes of
//! JSON. Unknown fields are refused; so is a frame over [`MAX_FRAME`].

use std::collections::HashMap;

use serde::{Deserialize, Serialize};
use serde_json::Value;

/// The protocol version a request and a response carry as `v`.
pub const PROTOCOL: u32 = 1;
/// The largest frame either side accepts, as large as a hook event may be.
pub const MAX_FRAME: usize = 16 * 1024 * 1024;
/// How far a request's `sent_at` may be from the service's clock.
pub const MAX_SKEW_SECS: u64 = 60;

/// What a request asks for.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Verb {
    /// An agent's hook event, answered as the hook would answer it.
    Hook,
    /// The service's state.
    Health,
    /// The holds awaiting reconciliation.
    Holds,
    /// Revokes an approval, a grant, a task authorization or an action digest.
    Revoke,
    /// Runs the recovery sweep now.
    Sweep,
    /// Loads the policy again.
    Reload,
    /// Stops the service.
    Shutdown,
    /// The executor claims a ticket: the service decides it again and records the
    /// dispatch, then returns what to run and the credentials it may run with.
    ExecBegin,
    /// The executor reports what the claimed ticket's command did.
    ExecEnd,
    /// The reviews put to a person for an action digest.
    Reviews,
    /// Records an approval of one exact action.
    Approve,
    /// Records a task authorization.
    Authorize,
    /// Releases a hold with what a person found.
    Reconcile,
    /// Pauses enforcement, if the policy allows it (see [`crate::pause`]).
    Pause,
    /// Ends a pause.
    Resume,
}

/// Who may call a verb. Roles are granted to operating-system users in
/// [`super::ServiceConfig`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum Role {
    /// Any user holding one of the other roles.
    Peer,
    Agent,
    Approver,
    Reconciler,
    Admin,
}

impl Verb {
    #[must_use]
    pub fn role(self) -> Role {
        match self {
            Self::Health => Role::Peer,
            Self::Hook | Self::ExecBegin | Self::ExecEnd | Self::Pause | Self::Resume => Role::Agent,
            Self::Revoke | Self::Reviews | Self::Approve | Self::Authorize => Role::Approver,
            Self::Holds | Self::Reconcile => Role::Reconciler,
            Self::Sweep | Self::Reload | Self::Shutdown => Role::Admin,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Request {
    pub v: u32,
    /// Unique per request: correlates the response and refuses a replay.
    pub id: String,
    /// The sender's clock, in seconds.
    pub sent_at: u64,
    pub verb: Verb,
    #[serde(default)]
    pub body: Value,
}

impl Request {
    #[must_use]
    pub fn new(verb: Verb, body: Value, now: u64) -> Self {
        Self {
            v: PROTOCOL,
            id: crate::engine::fresh_id("req"),
            sent_at: now,
            verb,
            body,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Response {
    pub v: u32,
    /// The request's id; empty when the request could not be read.
    pub id: String,
    pub ok: bool,
    #[serde(default, skip_serializing_if = "Value::is_null")]
    pub body: Value,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub error: Option<Refusal>,
}

/// Why a request was not served.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Refusal {
    pub code: String,
    pub message: String,
}

impl Refusal {
    #[must_use]
    pub fn new(code: &str, message: impl Into<String>) -> Self {
        Self {
            code: code.into(),
            message: message.into(),
        }
    }
}

impl Response {
    #[must_use]
    pub fn ok(id: &str, body: Value) -> Self {
        Self {
            v: PROTOCOL,
            id: id.into(),
            ok: true,
            body,
            error: None,
        }
    }

    #[must_use]
    pub fn refused(id: &str, refusal: Refusal) -> Self {
        Self {
            v: PROTOCOL,
            id: id.into(),
            ok: false,
            body: Value::Null,
            error: Some(refusal),
        }
    }
}

/// The body of [`Verb::Hook`].
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct HookBody {
    /// The integration: `claude-code`, `codex` or `cursor`.
    pub agent: String,
    /// The event as the agent gave it to the hook.
    pub event: Value,
    /// The agent's environment, which the analysis reads as the in-process hook
    /// reads its own. Asserted by the caller, never persisted.
    #[serde(default)]
    pub env: HashMap<String, String>,
}

/// The body of [`Verb::Revoke`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RevokeBody {
    pub id: String,
    #[serde(default)]
    pub reason: String,
}

/// The body of [`Verb::ExecBegin`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ExecBeginBody {
    pub ticket: String,
    /// The executor's environment, as [`HookBody::env`].
    #[serde(default)]
    pub env: HashMap<String, String>,
}

/// The body of [`Verb::ExecEnd`]: the outcome and the output, base64-encoded.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ExecEndBody {
    pub ticket: String,
    pub outcome: crate::executor::Outcome,
    #[serde(default)]
    pub stdout: String,
    #[serde(default)]
    pub stderr: String,
}

/// The body of [`Verb::Reviews`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ReviewsBody {
    pub digest: String,
}

/// `value` as a frame.
pub fn encode(value: &impl Serialize) -> Result<Vec<u8>, String> {
    let json = serde_json::to_vec(value).map_err(|e| e.to_string())?;
    if json.len() > MAX_FRAME {
        return Err(format!("message of {} bytes exceeds {MAX_FRAME}", json.len()));
    }
    let len = u32::try_from(json.len()).map_err(|e| e.to_string())?;
    let mut frame = len.to_be_bytes().to_vec();
    frame.extend_from_slice(&json);
    Ok(frame)
}

/// The length a frame header announces, refused when empty or over [`MAX_FRAME`].
pub fn frame_len(header: [u8; 4]) -> Result<usize, Refusal> {
    let len = u32::from_be_bytes(header) as usize;
    match len {
        0 => Err(Refusal::new("malformed", "empty message")),
        n if n > MAX_FRAME => Err(Refusal::new(
            "too_large",
            format!("message of {n} bytes exceeds {MAX_FRAME}"),
        )),
        n => Ok(n),
    }
}

/// Whether `id` may name a request: 8 to 64 letters, digits, `-` and `_`.
#[must_use]
pub fn valid_id(id: &str) -> bool {
    (8..=64).contains(&id.len()) && id.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
}

/// A request from the bytes of a frame. The id in the error is the request's when
/// it could be read, so the caller can correlate the refusal.
pub fn decode_request(bytes: &[u8]) -> Result<Request, (String, Refusal)> {
    let value: Value =
        serde_json::from_slice(bytes).map_err(|e| (String::new(), Refusal::new("malformed", e.to_string())))?;
    let id = value
        .get("id")
        .and_then(Value::as_str)
        .filter(|id| valid_id(id))
        .unwrap_or_default()
        .to_string();
    if let Some(v) = value
        .get("v")
        .and_then(Value::as_u64)
        .filter(|v| *v != u64::from(PROTOCOL))
    {
        return Err((
            id,
            Refusal::new(
                "unsupported_version",
                format!("protocol {v}; this service speaks {PROTOCOL}"),
            ),
        ));
    }
    let request: Request =
        serde_json::from_value(value).map_err(|e| (id.clone(), Refusal::new("malformed", e.to_string())))?;
    if !valid_id(&request.id) {
        return Err((String::new(), Refusal::new("malformed", "request id")));
    }
    Ok(request)
}
