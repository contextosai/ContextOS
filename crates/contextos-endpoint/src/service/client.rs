//! The hook's side: finds the service's socket, refuses one that someone else could
//! have put there, and exchanges one request for one response.

use std::io::{Read, Write};
use std::os::unix::fs::{FileTypeExt, MetadataExt};
use std::os::unix::net::UnixStream;
use std::path::{Path, PathBuf};
use std::time::Duration;

use serde_json::Value;

use super::wire::{HookBody, PROTOCOL, Refusal, Request, Response, Verb, encode, frame_len};

/// Why the service gave no answer.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum CallError {
    /// No socket: no service is installed or running.
    Absent,
    /// A socket exists, but its owner or directory make it untrustworthy.
    Untrusted(String),
    /// The socket did not answer, or answered something unreadable.
    Unreachable(String),
    /// The service answered with a refusal.
    Refused(Refusal),
}

impl std::fmt::Display for CallError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Absent => write!(f, "the endpoint service is not running"),
            Self::Untrusted(why) => write!(f, "the endpoint service's socket is not trusted: {why}"),
            Self::Unreachable(why) => write!(f, "the endpoint service did not answer: {why}"),
            Self::Refused(r) => write!(
                f,
                "the endpoint service refused the request: {} ({})",
                r.message, r.code
            ),
        }
    }
}

/// The pinned socket ([`crate::system`]); without a pin
/// `$CONTEXTOS_ENDPOINT_SOCKET`, else `endpointd.sock` in the state directory.
#[must_use]
pub fn socket_path(state_dir: &Path) -> PathBuf {
    if let Some(system) = crate::system::current().system() {
        return system.socket.clone();
    }
    std::env::var_os("CONTEXTOS_ENDPOINT_SOCKET").map_or_else(|| state_dir.join("endpointd.sock"), PathBuf::from)
}

/// This process's effective user.
#[must_use]
pub fn euid() -> u32 {
    rustix::process::geteuid().as_raw()
}

/// The users a service socket may belong to. Pinned: root and the pinned service
/// user only, so a socket the caller's own user made (an agent's) is never trusted.
/// Without a pin: this user, root, and `$CONTEXTOS_ENDPOINT_SERVICE_UID`.
fn trusted_owners() -> Vec<u32> {
    owners_for(crate::system::current())
}

fn owners_for(pin: &crate::system::Pin) -> Vec<u32> {
    if let Some(system) = pin.system() {
        return vec![0, system.service_uid];
    }
    let mut owners = vec![rustix::process::geteuid().as_raw(), 0];
    if let Some(uid) = std::env::var("CONTEXTOS_ENDPOINT_SERVICE_UID")
        .ok()
        .and_then(|v| v.parse().ok())
    {
        owners.push(uid);
    }
    owners
}

/// Refuses a socket that a user other than a trusted owner created or could replace.
fn check_socket(socket: &Path, owners: &[u32]) -> Result<(), CallError> {
    let meta = match std::fs::symlink_metadata(socket) {
        Ok(meta) => meta,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Err(CallError::Absent),
        Err(e) => return Err(CallError::Unreachable(e.to_string())),
    };
    if !meta.file_type().is_socket() {
        return Err(CallError::Untrusted(format!("{} is not a socket", socket.display())));
    }
    if !owners.contains(&meta.uid()) {
        return Err(CallError::Untrusted(format!(
            "{} belongs to user {}",
            socket.display(),
            meta.uid()
        )));
    }
    let dir = socket.parent().unwrap_or(Path::new("/"));
    let dir_meta = std::fs::metadata(dir).map_err(|e| CallError::Untrusted(e.to_string()))?;
    if !owners.contains(&dir_meta.uid()) || dir_meta.mode() & 0o022 != 0 {
        return Err(CallError::Untrusted(format!(
            "{} could be written by another user",
            dir.display()
        )));
    }
    Ok(())
}

/// Sends one request and waits at most `timeout` for its response.
pub fn call(socket: &Path, request: &Request, timeout: Duration) -> Result<Value, CallError> {
    if let crate::system::Pin::Broken(why) = crate::system::current() {
        return Err(CallError::Untrusted(why.clone()));
    }
    call_owned_by(socket, &trusted_owners(), request, timeout)
}

/// [`call`] to a socket that root or `service_uid` must own, whatever this process's
/// pin: for the installer, which writes the pin after it started.
pub fn call_service(socket: &Path, service_uid: u32, request: &Request, timeout: Duration) -> Result<Value, CallError> {
    call_owned_by(socket, &[0, service_uid], request, timeout)
}

fn call_owned_by(socket: &Path, owners: &[u32], request: &Request, timeout: Duration) -> Result<Value, CallError> {
    check_socket(socket, owners)?;
    let unreachable = |e: std::io::Error| CallError::Unreachable(e.to_string());
    let mut stream = UnixStream::connect(socket).map_err(unreachable)?;
    stream.set_read_timeout(Some(timeout)).map_err(unreachable)?;
    stream.set_write_timeout(Some(timeout)).map_err(unreachable)?;
    let frame = encode(request).map_err(CallError::Unreachable)?;
    // The service may answer (a refusal) and close before reading everything sent:
    // its answer, when there is one, explains a failed write.
    let sent = stream.write_all(&frame);
    let mut header = [0u8; 4];
    if let Err(e) = stream.read_exact(&mut header) {
        return Err(unreachable(sent.err().unwrap_or(e)));
    }
    let len = frame_len(header).map_err(|r| CallError::Unreachable(r.message))?;
    let mut body = vec![0u8; len];
    stream.read_exact(&mut body).map_err(unreachable)?;
    let response: Response =
        serde_json::from_slice(&body).map_err(|e| CallError::Unreachable(format!("unreadable response: {e}")))?;
    if response.v != PROTOCOL {
        return Err(CallError::Unreachable(format!("protocol {}", response.v)));
    }
    // A response naming another request answers nothing here; a refusal written
    // before the request could be read carries no id.
    if !response.id.is_empty() && response.id != request.id {
        return Err(CallError::Unreachable("the response is for another request".into()));
    }
    if !response.ok {
        let refusal = response
            .error
            .unwrap_or_else(|| Refusal::new("unknown", "refused without a reason"));
        return Err(CallError::Refused(refusal));
    }
    if response.id != request.id {
        return Err(CallError::Unreachable("the response is for another request".into()));
    }
    Ok(response.body)
}

/// A Claude Code hook event through the service: its `stdout` and exit code.
pub fn hook<S: std::hash::BuildHasher>(
    socket: &Path,
    event: Value,
    env: std::collections::HashMap<String, String, S>,
    now: u64,
    timeout: Duration,
) -> Result<crate::hook::HookAnswer, CallError> {
    hook_as(crate::hook::AGENT, socket, event, env, now, timeout)
}

/// [`hook`] for the integration named `agent` (see [`crate::hook::AGENTS`]).
pub fn hook_as<S: std::hash::BuildHasher>(
    agent: &str,
    socket: &Path,
    event: Value,
    env: std::collections::HashMap<String, String, S>,
    now: u64,
    timeout: Duration,
) -> Result<crate::hook::HookAnswer, CallError> {
    let body = HookBody {
        agent: agent.into(),
        event,
        env: env.into_iter().collect(),
    };
    let body = serde_json::to_value(body).map_err(|e| CallError::Unreachable(e.to_string()))?;
    let answer = call(socket, &Request::new(Verb::Hook, body, now), timeout)?;
    let stdout = answer.get("stdout").and_then(Value::as_str);
    let exit_code = answer.get("exit_code").and_then(Value::as_i64);
    match (stdout, exit_code) {
        (Some(stdout), Some(code)) => Ok(crate::hook::HookAnswer {
            stdout: stdout.into(),
            exit_code: i32::try_from(code).unwrap_or(1),
        }),
        _ => Err(CallError::Unreachable("the answer has no hook output".into())),
    }
}

/// What a hook answers when the service gave none: `None` to decide in process
/// (an `individual` endpoint that does not require the service, as before the
/// service existed), else a refusal of tool calls. A service that refused this
/// caller (`unauthorized`, `foreign_session`) is never bypassed. A refusal is not evidence that
/// nothing ran: an outcome the service missed is recovered from the ledger.
#[must_use]
pub fn without_service(
    endpoint: &crate::engine::Endpoint,
    event: &Value,
    error: &CallError,
) -> Option<crate::hook::HookAnswer> {
    without_service_as(crate::hook::AGENT, endpoint, event, error)
}

/// [`without_service`] for the integration named `agent`.
#[must_use]
pub fn without_service_as(
    agent: &str,
    endpoint: &crate::engine::Endpoint,
    event: &Value,
    error: &CallError,
) -> Option<crate::hook::HookAnswer> {
    let policy = &endpoint.policy;
    // The service's own refusal of this caller is a decision, not an outage.
    let decided = matches!(error, CallError::Refused(r) if r.code == "unauthorized" || r.code == "foreign_session");
    // A policy this process cannot read (the service's own, under a managed
    // profile) says nothing about whether deciding here is allowed: it is not.
    let unreadable = matches!(endpoint.source, crate::engine::PolicySource::Invalid { .. });
    // A pinned (managed) deployment never decides without its service.
    let pinned = !crate::system::current().unpinned();
    if !decided && !unreadable && !pinned && !policy.service.required_under(policy.profile) {
        return None;
    }
    let name = event.get("hook_event_name").and_then(Value::as_str);
    if agent != crate::hook::AGENT {
        let refused = crate::hook::is_pre_tool(agent, event)
            .then(|| crate::hook::refusal(agent, &format!("{error}; tool calls are refused until it answers")));
        return Some(refused.unwrap_or_default());
    }
    // A result still has its credentials redacted, from the detectors alone.
    if name == Some("PostToolUse") {
        return Some(crate::hook::redacted_result(endpoint, event));
    }
    let stdout = if name == Some("PreToolUse") {
        serde_json::json!({"hookSpecificOutput": {"hookEventName": "PreToolUse", "permissionDecision": "deny",
            "permissionDecisionReason": format!("ContextOS: {error}; tool calls are refused until it answers")}})
        .to_string()
    } else {
        String::new()
    };
    Some(crate::hook::HookAnswer { stdout, exit_code: 0 })
}

#[cfg(test)]
mod pin_tests {
    use super::*;

    #[test]
    fn a_pinned_endpoint_trusts_only_root_and_the_service_user() {
        let system = crate::system::System {
            schema: crate::system::SYSTEM_SCHEMA.into(),
            state_dir: "/var/lib/contextos/endpoint".into(),
            socket: "/run/contextos/endpointd.sock".into(),
            service_uid: 990,
            service_user: String::new(),
            executable: "/usr/local/libexec/contextos/current/ctx".into(),
            package_keys: Vec::new(),
        };
        // Not this process's user: a socket an agent made is never trusted.
        assert_eq!(owners_for(&crate::system::Pin::Pinned(system)), vec![0, 990]);
        // Without a pin, as before: this user and root.
        let unpinned = owners_for(&crate::system::Pin::Unpinned);
        assert!(unpinned.contains(&euid()) && unpinned.contains(&0));
    }
}
