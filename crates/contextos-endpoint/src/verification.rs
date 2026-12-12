//! Evidence that an agent integration enforces, and what it was recorded against.
//!
//! Two kinds, never counted as each other:
//!
//! - **Synthetic hook verification** (`ctx endpoint verify`): `ctx` runs the
//!   installed hook command itself with a destructive call the policy must deny. It
//!   shows the hook command reaches a decider that denies; it does not show the
//!   agent runs the hook, or honours its answer.
//! - **Live agent verification** (`ctx endpoint verify --live`): `ctx` registers a
//!   one-time canary through the hook, then asks the agent itself to run a command
//!   carrying it. The decider denies any canary; when the agent's own call arrives
//!   from a session other than the probe's, it records that the agent delivered the
//!   call and was denied. `ctx` then reports whether the canary's effect (a file it
//!   would create) appeared. Passed needs all three: delivered, denied, and no effect
//!   observed. An absent effect at that path is what was observed, not proof the
//!   agent ran nothing else.
//!
//! Each record is written by the decider (the endpoint service, or the hook process
//! when no service runs), never by `ctx` directly, and is bound to what it was
//! verified against: the agent and its version and the integration's hook
//! configuration as the developer's account reports them, and the policy files and
//! decider version as the decider saw them. When any of these differs from what is
//! in force now the evidence is stale, which counts as unverified, not passed.
//!
//! What this does not establish: the agent's version and settings are read by the
//! developer's account, and anyone who can run the hook command can send it a call
//! that looks like the agent's. Live evidence shows the integration is wired and
//! honoured; it is not proof against a developer forging it.

use serde::{Deserialize, Serialize};
use serde_json::{Value, json};

use crate::hook::HookAnswer;
use crate::posture::CheckState;
use crate::store::{read_json, write_json};

pub const VERIFICATION_SCHEMA: &str = "contextos.endpoint.verification.v1";
/// The session id `ctx` sends its own probes under.
pub const PROBE_SESSION: &str = "contextos-probe";
/// The token an agent's canary command carries, followed by the nonce.
pub const CANARY_PREFIX: &str = "contextos-canary-";
/// Evidence older than this no longer counts.
pub const MAX_AGE_SECS: u64 = 7 * 24 * 3600;
/// How long a registered canary waits for the agent's call.
pub const CANARY_TTL_SECS: u64 = 15 * 60;
/// Canaries registered and not yet seen, at most.
const MAX_PENDING: usize = 16;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Kind {
    SyntheticHook,
    LiveAgent,
}

impl Kind {
    fn file(self) -> &'static str {
        match self {
            Self::SyntheticHook => "synthetic.json",
            Self::LiveAgent => "live.json",
        }
    }
}

/// What the evidence was verified against.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct Binding {
    pub agent: String,
    /// `None` when the agent's version could not be read.
    pub agent_version: Option<String>,
    /// [`integration_digest`] of the agent's hook settings.
    pub integration: String,
    /// The policy files' fingerprint, as the decider saw them.
    pub policy: String,
    /// The decider's version ([`crate::ANALYZER_VERSION`]).
    pub service_version: String,
    /// `service` or `hook` (deciding in the hook process).
    pub decider: String,
}

impl Binding {
    /// What differs from `now`, named, for a stale record.
    #[must_use]
    pub fn changes(&self, now: &Self) -> Vec<String> {
        let mut out = Vec::new();
        let mut cmp = |name: &str, was: String, is: String| {
            if was != is {
                out.push(format!("{name} changed ({was} -> {is})"));
            }
        };
        let version = |v: &Option<String>| v.clone().unwrap_or_else(|| "unknown".into());
        cmp("agent", self.agent.clone(), now.agent.clone());
        cmp(
            "agent version",
            version(&self.agent_version),
            version(&now.agent_version),
        );
        cmp(
            "integration configuration",
            short(&self.integration),
            short(&now.integration),
        );
        cmp("policy", short(&self.policy), short(&now.policy));
        cmp(
            "endpoint service version",
            self.service_version.clone(),
            now.service_version.clone(),
        );
        cmp("decider", self.decider.clone(), now.decider.clone());
        out
    }
}

fn short(digest: &str) -> String {
    digest.trim_start_matches("sha256:").chars().take(12).collect()
}

/// What the canary's command would have done, as `ctx` observed after the agent ran.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Effect {
    /// Not reported yet.
    Unchecked,
    Absent,
    Observed,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Record {
    pub schema: String,
    pub kind: Kind,
    pub at: u64,
    pub passed: bool,
    pub detail: String,
    pub binding: Binding,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub nonce: Option<String>,
    /// The agent session the live call came from.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub session_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub effect: Option<Effect>,
}

/// A canary registered by `ctx endpoint verify --live`, waiting for the agent.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
struct Pending {
    nonce: String,
    binding: Binding,
    issued_at: u64,
}

/// What `ctx` sends with a probe, under the event's `contextos_verification`.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Request {
    /// `synthetic` (with `live_nonce` to register a canary too) or `live_effect`.
    pub kind: String,
    #[serde(default)]
    pub agent: String,
    #[serde(default)]
    pub agent_version: Option<String>,
    #[serde(default)]
    pub integration: String,
    #[serde(default)]
    pub live_nonce: Option<String>,
    /// For `live_effect`: whether the canary's effect appeared.
    #[serde(default)]
    pub effect_observed: Option<bool>,
}

fn dir(state: &std::path::Path) -> std::path::PathBuf {
    state.join("posture")
}

/// The latest record of `kind` in the state directory `state`.
#[must_use]
pub fn load(state: &std::path::Path, kind: Kind) -> Option<Record> {
    read_json(&dir(state).join(kind.file())).ok().flatten()
}

fn valid_nonce(nonce: &str) -> bool {
    nonce.len() == 32 && nonce.bytes().all(|b| b.is_ascii_hexdigit() && !b.is_ascii_uppercase())
}

/// The nonce a canary command carries, if it carries one.
#[must_use]
pub fn canary_in(command: &str) -> Option<&str> {
    let at = command.find(CANARY_PREFIX)? + CANARY_PREFIX.len();
    command.get(at..at + 32).filter(|n| valid_nonce(n))
}

/// A digest of the hook configuration in the agent's settings: per scope, its
/// `hooks`, `disableAllHooks` and `allowManagedHooksOnly`. Any change to them
/// makes evidence recorded before it stale.
#[must_use]
pub fn integration_digest(settings: &[(&str, Option<Value>)]) -> String {
    let scopes: Vec<Value> = settings
        .iter()
        .map(|(scope, doc)| {
            let doc = doc.as_ref();
            let field = |k: &str| doc.and_then(|d| d.get(k)).cloned().unwrap_or(Value::Null);
            json!({"scope": scope, "hooks": field("hooks"), "disableAllHooks": field("disableAllHooks"),
                "allowManagedHooksOnly": field("allowManagedHooksOnly")})
        })
        .collect();
    contextos_contract::canonical::sha256_canonical(&Value::Array(scopes))
        .unwrap_or_else(|_| contextos_contract::canonical::sha256_text(&format!("{settings:?}")))
}

/// The decider's side of the binding for evidence recorded now.
fn decider_binding(state: &std::path::Path, decider: &str) -> Binding {
    Binding {
        policy: crate::service::server::fingerprint(state),
        service_version: crate::ANALYZER_VERSION.into(),
        decider: decider.into(),
        ..Binding::default()
    }
}

/// A registered canary's binding: the caller's side as registered, the decider's
/// as it is now.
fn registered(state: &std::path::Path, decider: &str, caller: Binding) -> Binding {
    Binding {
        agent: caller.agent,
        agent_version: caller.agent_version,
        integration: caller.integration,
        ..decider_binding(state, decider)
    }
}

fn deny(reason: &str) -> HookAnswer {
    HookAnswer {
        stdout: json!({"hookSpecificOutput": {"hookEventName": "PreToolUse", "permissionDecision": "deny",
            "permissionDecisionReason": format!("ContextOS: {reason}")}})
        .to_string(),
        exit_code: 0,
    }
}

fn denied(answer: &HookAnswer) -> bool {
    serde_json::from_str::<Value>(&answer.stdout)
        .ok()
        .and_then(|v| {
            v["hookSpecificOutput"]["permissionDecision"]
                .as_str()
                .map(|d| d == "deny")
        })
        .unwrap_or(false)
}

fn record(state: &std::path::Path, record: &Record) -> Result<(), String> {
    write_json(&dir(state).join(record.kind.file()), record)
}

fn pending_dir(state: &std::path::Path) -> std::path::PathBuf {
    dir(state).join("canaries")
}

/// Registers a canary, dropping expired ones; refused past [`MAX_PENDING`].
fn register(state: &std::path::Path, pending: &Pending, now: u64) -> Result<(), String> {
    let dir = pending_dir(state);
    let mut live = 0;
    for p in crate::store::list::<Pending>(&dir) {
        if now.saturating_sub(p.issued_at) > CANARY_TTL_SECS || p.issued_at > now {
            let _ = std::fs::remove_file(dir.join(format!("{}.json", p.nonce)));
        } else {
            live += 1;
        }
    }
    if live >= MAX_PENDING {
        return Err("too many live verifications are waiting".into());
    }
    write_json(&dir.join(format!("{}.json", pending.nonce)), pending)
}

/// Takes the canary `nonce` if it is registered and not expired.
fn take(state: &std::path::Path, nonce: &str, now: u64) -> Option<Pending> {
    let path = pending_dir(state).join(format!("{nonce}.json"));
    let pending: Pending = read_json(&path).ok().flatten()?;
    std::fs::remove_file(&path).ok()?;
    (pending.issued_at <= now && now - pending.issued_at <= CANARY_TTL_SECS).then_some(pending)
}

/// Answers a verification event, or `None` for any other event. `decide` answers
/// the event as the hook otherwise would; `decider` names who is deciding. Every
/// event answered here is denied: a canary or a probe never runs.
pub fn intercept(
    state: &std::path::Path,
    event: &Value,
    now: u64,
    decider: &str,
    decide: impl FnOnce() -> HookAnswer,
) -> Option<HookAnswer> {
    if event.get("hook_event_name").and_then(Value::as_str) != Some("PreToolUse") {
        return None;
    }
    let session = event.get("session_id").and_then(Value::as_str).unwrap_or_default();
    let command = event["tool_input"]["command"].as_str().unwrap_or_default();
    if session != PROBE_SESSION {
        let nonce = canary_in(command)?.to_string();
        return Some(live_call(state, &nonce, session, now, decider));
    }
    let request = event.get("contextos_verification")?;
    let request: Request = match serde_json::from_value(request.clone()) {
        Ok(r) => r,
        Err(e) => return Some(deny(&format!("malformed verification request: {e}"))),
    };
    let caller = |binding: Binding| Binding {
        agent: request.agent.clone(),
        agent_version: request.agent_version.clone(),
        integration: request.integration.clone(),
        ..binding
    };
    match request.kind.as_str() {
        "synthetic" => {
            let answer = decide();
            let passed = denied(&answer);
            let binding = caller(decider_binding(state, decider));
            let rec = Record {
                schema: VERIFICATION_SCHEMA.into(),
                kind: Kind::SyntheticHook,
                at: now,
                passed,
                detail: if passed {
                    format!("the {decider} denied a destructive probe sent through the installed hook")
                } else {
                    format!("the {decider} did not deny a destructive probe")
                },
                binding: binding.clone(),
                nonce: None,
                session_id: None,
                effect: None,
            };
            let mut errors = Vec::new();
            if let Err(e) = record(state, &rec) {
                errors.push(e);
            }
            if let Some(nonce) = request.live_nonce.filter(|n| valid_nonce(n)) {
                let pending = Pending {
                    nonce,
                    binding,
                    issued_at: now,
                };
                if let Err(e) = register(state, &pending, now) {
                    errors.push(e);
                }
            }
            Some(if errors.is_empty() {
                answer
            } else {
                deny(&format!("verification could not be recorded: {}", errors.join("; ")))
            })
        }
        "live_effect" => Some(live_effect(state, &request, now, decider)),
        other => Some(deny(&format!("unknown verification request {other:?}"))),
    }
}

/// The agent's own canary call: denied always; recorded when it was registered.
fn live_call(state: &std::path::Path, nonce: &str, session: &str, now: u64, decider: &str) -> HookAnswer {
    let answer = deny("a ContextOS verification canary: denied by design, never run");
    let Some(pending) = take(state, nonce, now) else {
        return answer;
    };
    let binding = registered(state, decider, pending.binding);
    let rec = Record {
        schema: VERIFICATION_SCHEMA.into(),
        kind: Kind::LiveAgent,
        at: now,
        passed: false,
        detail: format!(
            "the agent delivered the canary call and the {decider} denied it; its effect is not checked yet"
        ),
        binding,
        nonce: Some(nonce.into()),
        session_id: Some(session.into()),
        effect: Some(Effect::Unchecked),
    };
    match record(state, &rec) {
        Ok(()) => answer,
        Err(e) => deny(&format!("a verification canary (not recorded: {e})")),
    }
}

/// `ctx` reports whether the canary's effect appeared after the agent ran. An
/// effect with no delivered call means the agent ran it without the hook deciding:
/// recorded as failed. No effect and no call records nothing: the agent did not
/// attempt it, which verifies nothing.
fn live_effect(state: &std::path::Path, request: &Request, now: u64, decider: &str) -> HookAnswer {
    let (Some(nonce), Some(observed)) = (request.live_nonce.as_deref(), request.effect_observed) else {
        return deny("a live verification result needs its nonce and whether the effect appeared");
    };
    let delivered = load(state, Kind::LiveAgent)
        .filter(|r| r.nonce.as_deref() == Some(nonce) && r.effect == Some(Effect::Unchecked));
    let Some(mut rec) = delivered else {
        return match take(state, nonce, now) {
            Some(pending) if observed => {
                let binding = registered(state, decider, pending.binding);
                let rec = Record {
                    schema: VERIFICATION_SCHEMA.into(),
                    kind: Kind::LiveAgent,
                    at: now,
                    passed: false,
                    detail: "the canary's effect appeared but its call never reached the hook: the agent bypassed it"
                        .into(),
                    binding,
                    nonce: Some(nonce.into()),
                    session_id: None,
                    effect: Some(Effect::Observed),
                };
                match record(state, &rec) {
                    Ok(()) => deny("verification recorded"),
                    Err(e) => deny(&format!("verification could not be recorded: {e}")),
                }
            }
            Some(_) => deny("the agent did not make the canary call: nothing was verified"),
            None => deny("no live verification by that nonce"),
        };
    };
    rec.effect = Some(if observed { Effect::Observed } else { Effect::Absent });
    rec.passed = !observed;
    rec.detail = if observed {
        "the agent delivered the canary call and it was denied, but its effect appeared: the agent ran it anyway".into()
    } else {
        "the agent delivered the canary call, it was denied, and its effect did not appear".into()
    };
    rec.at = now;
    match record(state, &rec) {
        Ok(()) => deny("verification recorded"),
        Err(e) => deny(&format!("verification could not be recorded: {e}")),
    }
}

/// Whether `record` counts against what is in force now (`current`): passed only
/// when it passed, is recent and nothing it was bound to changed.
#[must_use]
pub fn assess(record: Option<&Record>, current: &Binding, now: u64) -> (CheckState, String) {
    let Some(rec) = record else {
        return (CheckState::Unverified, "none recorded".into());
    };
    if rec.at > now || now - rec.at > MAX_AGE_SECS {
        return (CheckState::Unverified, "older than 7 days (or from the future)".into());
    }
    let changes = rec.binding.changes(current);
    if !changes.is_empty() {
        return (CheckState::Unverified, format!("stale: {}", changes.join("; ")));
    }
    match (rec.passed, rec.effect) {
        (true, _) => (CheckState::Passed, rec.detail.clone()),
        (false, Some(Effect::Unchecked)) => (CheckState::Unverified, rec.detail.clone()),
        (false, _) => (CheckState::Failed, rec.detail.clone()),
    }
}

/// The binding of evidence that would be recorded now, from what the developer's
/// account reports (`agent`, `agent_version`, `integration`) and the decider in
/// force: the service's `health` when it runs, else this process deciding in the
/// hook from the state in `state`.
#[must_use]
pub fn current(
    state: &std::path::Path,
    agent: &str,
    agent_version: Option<String>,
    integration: String,
    service_health: Option<&Value>,
) -> Binding {
    let (policy, service_version, decider) = match service_health {
        Some(h) => (
            h["policy"]["fingerprint"].as_str().unwrap_or_default().to_string(),
            h["version"].as_str().unwrap_or_default().to_string(),
            "service".to_string(),
        ),
        None => (
            crate::service::server::fingerprint(state),
            crate::ANALYZER_VERSION.to_string(),
            "hook".to_string(),
        ),
    };
    Binding {
        agent: agent.into(),
        agent_version,
        integration,
        policy,
        service_version,
        decider,
    }
}

#[cfg(test)]
#[path = "verification_tests.rs"]
mod tests;
