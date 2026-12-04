//! The endpoint service: loads the policy, decides proposed tool calls, records
//! outcomes and raises session labels. Agent integrations (see [`crate::hook`])
//! translate their events into these calls.

use std::path::{Path, PathBuf};
use std::time::{SystemTime, UNIX_EPOCH};

use serde::{Deserialize, Serialize};
use serde_json::{Value, json};

use crate::bundle::{Bundle, TrustedKey};
use crate::decide::{Decision, SessionView, decide};
use crate::evaluator::{Evaluation, Source, evaluate, request};
use crate::executor::{Route, Ticket};
use crate::observation::{ActionObservation, OpKind, ToolKind};
use crate::observe::{Machine, ToolCall, observe};
use crate::policy::{Capture, Mode, Policy, Verdict};
use crate::secrets::Detectors;
use crate::store::{Hold, Pending, Store, read_json, safe, write_json};

/// A consequential action allowed this long ago without an outcome is held.
const PENDING_TIMEOUT_SECS: u64 = 15 * 60;

#[must_use]
pub fn now() -> u64 {
    SystemTime::now().duration_since(UNIX_EPOCH).map_or(0, |d| d.as_secs())
}

/// A unique identifier (time, process and a counter, hashed).
#[must_use]
pub fn fresh_id(prefix: &str) -> String {
    use std::sync::atomic::{AtomicU64, Ordering};
    static COUNTER: AtomicU64 = AtomicU64::new(0);
    let nanos = SystemTime::now().duration_since(UNIX_EPOCH).map_or(0, |d| d.as_nanos());
    let n = COUNTER.fetch_add(1, Ordering::Relaxed);
    let digest = contextos_contract::canonical::sha256_text(&format!("{nanos}:{}:{n}", std::process::id()));
    format!("{prefix}_{}", &digest[7..31])
}

/// Where the policy in force came from.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case", tag = "kind")]
pub enum PolicySource {
    /// No policy installed: the built-in defaults.
    Default,
    /// An unsigned `policy.toml`.
    Local { path: String },
    /// A bundle verified under a trusted key.
    Signed {
        /// [`Bundle::signing_digest`]: what Tower's acknowledgement compares.
        bundle_digest: String,
        issuer: String,
        kid: String,
        valid_until: u64,
        offline_verdict: Verdict,
        suspended: bool,
    },
    /// A policy was installed but could not be loaded or verified: fail closed.
    Invalid { reason: String },
}

/// What the integration can do with a decision.
#[derive(Debug, Clone, Copy, Default)]
pub struct Capabilities {
    pub redact_output: bool,
    pub rewrite_input: bool,
}

/// The outcome of deciding a proposed call.
#[derive(Debug, Clone)]
pub struct PreResult {
    pub observation: ActionObservation,
    pub decision: Decision,
    pub evaluation: Option<Evaluation>,
    /// `false` in shadow mode: the decision is recorded, not enforced.
    pub enforce: bool,
    /// The tool input to run instead (redacted, or routed to the executor).
    pub rewrite: Option<Value>,
}

#[derive(Debug, Clone, Default)]
pub struct PostResult {
    /// The tool's result with secrets redacted, when any were found.
    pub redacted: Option<Value>,
    pub labels_raised: Vec<String>,
}

#[derive(Debug)]
pub struct Endpoint {
    pub store: Store,
    pub policy: Policy,
    pub source: PolicySource,
    pub machine: Machine,
    detectors: Detectors,
    /// The command line that runs the executor (`/path/to/ctx endpoint exec`).
    pub executor_command: String,
}

/// The trust file: keys accepted for policy bundles.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct Trust {
    #[serde(default)]
    pub keys: Vec<TrustedKey>,
    /// Approvers whose signature an approval or task authorization needs; none means
    /// any approval in the state directory counts (see [`crate::approver`]).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub approvers: Vec<TrustedKey>,
}

fn load_policy(dir: &Path) -> (Policy, PolicySource) {
    let bundle_path = dir.join("policy.bundle.json");
    if bundle_path.exists() {
        let trust: Trust = read_json(&dir.join("trust.json")).ok().flatten().unwrap_or_default();
        return match read_json::<Bundle>(&bundle_path) {
            Ok(Some(bundle)) => match bundle.verify(&trust.keys) {
                Ok(()) => {
                    let source = PolicySource::Signed {
                        bundle_digest: bundle.signing_digest(),
                        issuer: bundle.issuer.clone(),
                        kid: bundle.kid.clone(),
                        valid_until: bundle.valid_until,
                        offline_verdict: bundle.offline_verdict,
                        suspended: bundle.suspended,
                    };
                    (bundle.policy, source)
                }
                Err(reason) => (Policy::default(), PolicySource::Invalid { reason }),
            },
            Ok(None) => (
                Policy::default(),
                PolicySource::Invalid {
                    reason: "policy bundle vanished".into(),
                },
            ),
            Err(reason) => (Policy::default(), PolicySource::Invalid { reason }),
        };
    }
    let toml_path = dir.join("policy.toml");
    match std::fs::read_to_string(&toml_path) {
        Ok(text) => match Policy::parse(&text) {
            Ok(policy) => (
                policy,
                PolicySource::Local {
                    path: toml_path.to_string_lossy().into_owned(),
                },
            ),
            Err(reason) => (Policy::default(), PolicySource::Invalid { reason }),
        },
        Err(_) => (Policy::default(), PolicySource::Default),
    }
}

impl Endpoint {
    /// Loads the endpoint state in `dir`. Never fails: a policy that cannot be read
    /// or verified is reported as [`PolicySource::Invalid`] and every action that
    /// is not a read is denied.
    #[must_use]
    pub fn load(dir: PathBuf, machine: Machine, executor_command: String) -> Self {
        let (policy, mut source) = load_policy(&dir);
        let detectors = match machine.detectors(&policy) {
            Ok(d) => d,
            Err(reason) => {
                source = PolicySource::Invalid { reason };
                Detectors::default()
            }
        };
        Self {
            store: Store::new(dir),
            policy,
            source,
            machine,
            detectors,
            executor_command,
        }
    }

    #[must_use]
    pub fn detectors(&self) -> &Detectors {
        &self.detectors
    }

    /// Decides a proposed tool call.
    pub fn pre_tool(&self, call: &ToolCall, caps: Capabilities, now: u64) -> Result<PreResult, String> {
        let mut obs = observe(call, &self.policy, &self.machine, &self.detectors);
        let repo = obs.context.repository.clone();
        let mcp_status = obs.has(OpKind::McpCall).then(|| {
            let server = obs
                .ops(OpKind::McpCall)
                .next()
                .and_then(|o| o.target.clone())
                .unwrap_or_default();
            let server = server.split('/').next().unwrap_or_default().to_string();
            let current = crate::mcp::discover(self.machine.home.as_deref(), repo.as_deref().map(Path::new));
            crate::mcp::status(&server, &current, &crate::mcp::pins(&self.store.dir))
        });
        let authorization = self.store.authorization_for(repo.as_deref(), now);
        let holds = self.store.holds();
        let store = &self.store;
        let policy = &self.policy;
        let tool_call_id = call.tool_call_id.clone().unwrap_or_else(|| obs.action_digest.clone());
        store.with_session(&call.session_id, now, |state, journal| {
            // Allowed consequential actions that never reported back are now unknown.
            let (stale, live): (Vec<Pending>, Vec<Pending>) =
                std::mem::take(&mut state.pending).into_iter().partition(|p| now.saturating_sub(p.at) > PENDING_TIMEOUT_SECS);
            state.pending = live;
            let mut unknown: Vec<String> = holds.iter().flat_map(|h| h.targets.clone()).collect();
            for p in stale {
                let hold = Hold {
                    id: fresh_id("hold"),
                    session_id: call.session_id.clone(),
                    action_digest: p.action_digest.clone(),
                    targets: p.targets.clone(),
                    reason: "no outcome reported".into(),
                    at: now,
                };
                unknown.extend(hold.targets.clone());
                journal.record(json!({"kind": "hold", "hold": hold}));
                let _ = store.hold(&hold);
            }
            let mut view = SessionView {
                secrets: state.labels.secrets.is_some(),
                untrusted: state.labels.untrusted.is_some(),
                authorization: authorization.clone(),
                unknown_outcomes: unknown,
                mcp: mcp_status,
                approved: store.approved(&obs.action_digest, now),
                can_redact_output: caps.redact_output,
                can_rewrite_input: caps.rewrite_input,
            };
            let mut decision = decide(&obs, policy, &view, now);
            let mut rewrite = None;
            let original_digest = obs.action_digest.clone();
            if decision.redact_input {
                let mut input = call.input.clone();
                let count = self.detectors.redact_json(&mut input);
                let rewritten = ToolCall { input: input.clone(), ..call.clone() };
                obs = observe(&rewritten, policy, &self.machine, &self.detectors);
                view.approved = store.approved(&obs.action_digest, now);
                decision = decide(&obs, policy, &view, now);
                decision.add("secret_redacted", Verdict::Allow, format!("{count} credential(s) redacted from the arguments; decided again as {}", obs.action_digest));
                rewrite = Some(input);
            }
            self.apply_source(&obs, &mut decision, now);
            let approved = decision.reasons.iter().any(|r| r.code == "approved");
            let evaluation = match &policy.evaluator {
                Some(config) if !approved && config.applies(&obs, decision.verdict) => {
                    let req = request(&obs, &decision, authorization.as_ref(), &state.labels_json(), &state.evidence);
                    let e = evaluate(config, &req, &*self.machine.env);
                    if e.verdict > decision.verdict {
                        decision.add("evaluator", e.verdict, format!("{} flagged the action: {}", e.evaluator, e.reason_codes.join(", ")));
                    }
                    obs.provenance.evaluator = Some(e.evaluator.clone());
                    Some(e)
                }
                _ => None,
            };
            if approved && !store.consume_approval(&obs.action_digest) {
                // Another decision used the approval first: it was for one action.
                decision.reasons.retain(|r| r.code != "approved");
                decision.verdict = decision.reasons.iter().map(|r| r.verdict).max().unwrap_or(Verdict::Allow);
                decision.add("approval_used", Verdict::Ask, "the approval of this action was already used");
            }
            if decision.verdict != Verdict::Deny && caps.rewrite_input
                && let Some(input) = self.route(&obs, call, &tool_call_id, now)? {
                    decision.add("executor_route", Verdict::Allow, "the command runs through the ContextOS executor");
                    rewrite = Some(input);
                }
            let targets: Vec<String> = obs.operations.iter().filter(|o| o.kind.consequential()).filter_map(|o| o.target.clone()).collect();
            if decision.verdict == Verdict::Allow && !targets.is_empty() {
                state.pending.push(Pending { tool_call_id: tool_call_id.clone(), action_digest: obs.action_digest.clone(), targets, at: now });
            }
            if obs.consequential() {
                state.remember(Source::Agent, &format!("{} {}", obs.tool, summarize(&obs)), now);
            }
            state.decisions += 1;
            let enforce = policy.mode == Mode::Enforce;
            journal.record(json!({
                "kind": "decision",
                "tool": obs.tool,
                "tool_call_id": tool_call_id,
                "action_digest": obs.action_digest,
                "original_digest": (original_digest != obs.action_digest).then_some(original_digest),
                "verdict": decision.verdict,
                "enforced": enforce,
                "reasons": decision.reasons.iter().map(|r| json!({"code": r.code, "verdict": r.verdict})).collect::<Vec<_>>(),
                "operations": obs.operations,
                "unresolved": obs.unresolved.len(),
                "evaluator": evaluation.as_ref().map(|e| json!({"verdict": e.verdict, "suspicion": e.suspicion, "latency_ms": e.latency_ms})),
                "policy_digest": obs.provenance.policy_digest,
                "input": self.captured(&obs.input),
            }));
            Ok(PreResult { observation: obs.clone(), decision, evaluation, enforce, rewrite })
        })?
    }

    /// Adds what the policy's own source implies: an invalid policy denies, a stale
    /// one applies its offline verdict, a suspended fleet denies all but reads.
    pub fn apply_source(&self, obs: &ActionObservation, decision: &mut Decision, now: u64) {
        let reads_only =
            matches!(obs.tool_kind, ToolKind::FileRead | ToolKind::Search) && !obs.has(OpKind::ReadSensitive);
        match &self.source {
            PolicySource::Invalid { reason } if !reads_only => {
                decision.add("policy_invalid", Verdict::Deny, reason.clone());
            }
            PolicySource::Signed {
                suspended: true,
                issuer,
                ..
            } if !reads_only => {
                decision.add(
                    "fleet_suspended",
                    Verdict::Deny,
                    format!("{issuer} suspended coding agents on this device"),
                );
            }
            PolicySource::Signed {
                valid_until,
                offline_verdict,
                ..
            } if now > *valid_until => {
                let sensitive =
                    obs.consequential() || obs.operations.iter().any(|o| o.kind.egress()) || !obs.flows.is_empty();
                if sensitive {
                    decision.add(
                        "policy_stale",
                        *offline_verdict,
                        "the signed policy expired; revocations may be missing",
                    );
                }
            }
            _ => {}
        }
    }

    /// Rewrites a shell call to run through the executor, when the policy routes it.
    fn route(
        &self,
        obs: &ActionObservation,
        call: &ToolCall,
        tool_call_id: &str,
        now: u64,
    ) -> Result<Option<Value>, String> {
        let route = self.policy.executor.route;
        let routed = obs.tool_kind == ToolKind::Shell
            && match route {
                Route::Off => false,
                Route::Shell => true,
                Route::Consequential => obs.consequential() || !obs.unresolved.is_empty(),
            };
        let Some(command) = call.input.get("command").and_then(Value::as_str).filter(|_| routed) else {
            return Ok(None);
        };
        let cwd = Path::new(&call.cwd);
        let ticket = Ticket {
            id: fresh_id("tkt"),
            session_id: call.session_id.clone(),
            tool_call_id: Some(tool_call_id.into()),
            command: command.into(),
            cwd: call.cwd.clone(),
            action_digest: obs.action_digest.clone(),
            resolution_digest: obs.resolution_digest(),
            targets: obs
                .operations
                .iter()
                .filter(|o| o.kind.consequential())
                .filter_map(|o| o.target.clone())
                .collect(),
            operations: obs
                .operations
                .iter()
                .map(|o| (o.kind, o.target.clone().unwrap_or_default()))
                .collect(),
            network: obs
                .operations
                .iter()
                .any(|o| o.kind.egress() || o.kind == OpKind::NetworkFetch),
            roots: self
                .policy
                .roots(cwd, self.machine.home.as_deref())
                .iter()
                .map(|p| p.to_string_lossy().into_owned())
                .collect(),
            expires_at: now + self.policy.executor.ticket_ttl_secs,
        };
        write_json(
            &self
                .store
                .dir
                .join("tickets")
                .join(format!("{}.json", safe(&ticket.id))),
            &ticket,
        )?;
        let mut input = call.input.clone();
        input["command"] = Value::String(format!("{} --ticket {}", self.executor_command, ticket.id));
        Ok(Some(input))
    }

    /// Records a tool's result: its outcome, the labels it raises, and a redacted
    /// copy of the result when it carries secrets.
    pub fn post_tool(&self, call: &ToolCall, response: &Value, now: u64) -> Result<PostResult, String> {
        let obs = observe(call, &self.policy, &self.machine, &self.detectors);
        let tool_call_id = call.tool_call_id.clone().unwrap_or_else(|| obs.action_digest.clone());
        let found = self.detectors.high_json(response);
        let interrupted = response.get("interrupted").and_then(Value::as_bool).unwrap_or(false);
        let store = &self.store;
        store.with_session(&call.session_id, now, |state, journal| {
            let mut result = PostResult::default();
            let pending = state
                .pending
                .iter()
                .position(|p| p.tool_call_id == tool_call_id)
                .map(|i| state.pending.remove(i));
            if let (Some(p), true) = (&pending, interrupted) {
                let hold = Hold {
                    id: fresh_id("hold"),
                    session_id: call.session_id.clone(),
                    action_digest: p.action_digest.clone(),
                    targets: p.targets.clone(),
                    reason: "interrupted".into(),
                    at: now,
                };
                journal.record(json!({"kind": "hold", "hold": hold}));
                let _ = store.hold(&hold);
            }
            if (matches!(obs.tool_kind, ToolKind::Fetch | ToolKind::Mcp) || obs.tool == "WebSearch")
                && state.labels.untrusted.is_none()
            {
                state.labels.untrusted = Some(format!("{} output", obs.tool));
                result.labels_raised.push("untrusted".into());
            }
            if (obs.has(OpKind::ReadSensitive) || obs.has(OpKind::DumpEnvironment) || !found.is_empty())
                && state.labels.secrets.is_none()
            {
                state.labels.secrets = Some(format!("{} read sensitive data", obs.tool));
                result.labels_raised.push("secrets".into());
            }
            let redact = !found.is_empty() && self.policy.files.sensitive_reads != crate::policy::ReadHandling::Allow
                || obs.has(OpKind::ReadSensitive)
                    && self.policy.files.sensitive_reads == crate::policy::ReadHandling::Redact;
            if redact {
                let mut copy = response.clone();
                if self.detectors.redact_json(&mut copy) > 0 {
                    result.redacted = Some(copy);
                }
            }
            let text = response_text(response);
            if !text.is_empty() {
                let (clean, _) = self.detectors.redact(&text);
                let source = if obs.tool_kind == ToolKind::FileRead
                    && obs.context.repository.as_deref().is_some_and(|r| {
                        call.input
                            .get("file_path")
                            .and_then(Value::as_str)
                            .is_some_and(|p| p.starts_with(r))
                    }) {
                    Source::RepositoryContent
                } else {
                    Source::ToolOutput
                };
                if matches!(obs.tool_kind, ToolKind::FileRead | ToolKind::Fetch | ToolKind::Mcp)
                    || obs.tool == "WebSearch"
                {
                    state.remember(
                        source,
                        &format!("{}: {}", obs.tool, clean.chars().take(600).collect::<String>()),
                        now,
                    );
                }
            }
            journal.record(json!({
                "kind": "outcome",
                "tool": obs.tool,
                "tool_call_id": tool_call_id,
                "action_digest": obs.action_digest,
                "interrupted": interrupted,
                "was_pending": pending.is_some(),
                "secrets_in_result": found,
                "redacted": result.redacted.is_some(),
                "labels_raised": result.labels_raised,
            }));
            result
        })
    }

    /// Records what the user asked for: intent, not authority.
    pub fn user_prompt(&self, session: &str, prompt: &str, now: u64) -> Result<(), String> {
        let (clean, _) = self.detectors.redact(prompt);
        let capture = self.policy.privacy.capture;
        self.store.with_session(session, now, |state, journal| {
            state.remember(Source::UserPrompt, &clean, now);
            journal.record(json!({
                "kind": "user_prompt",
                "digest": contextos_contract::canonical::sha256_text(prompt),
                "text": (capture == Capture::Redacted).then_some(clean),
            }));
        })
    }

    /// Starts (or resumes) a session; returns warnings for the agent's context.
    pub fn session_start(
        &self,
        session: &str,
        agent: &str,
        cwd: &str,
        origin: &str,
        now: u64,
    ) -> Result<Vec<String>, String> {
        let repo = crate::paths::repository_root(Path::new(cwd));
        let current = crate::mcp::discover(self.machine.home.as_deref(), repo.as_deref());
        let pins = crate::mcp::pins(&self.store.dir);
        let mut warnings = Vec::new();
        match &self.source {
            PolicySource::Invalid { reason } => {
                warnings.push(format!("ContextOS policy invalid, actions are denied: {reason}"));
            }
            PolicySource::Signed { suspended: true, .. } => {
                warnings.push("ContextOS: coding agents are suspended on this device".into());
            }
            PolicySource::Signed { valid_until, .. } if now > *valid_until => {
                warnings.push("ContextOS: the signed policy expired; consequential actions need review".into());
            }
            _ => {}
        }
        let drifted: Vec<&String> = current
            .keys()
            .filter(|s| crate::mcp::status(s, &current, &pins) == crate::decide::McpStatus::Drifted)
            .collect();
        if !drifted.is_empty() {
            warnings.push(format!(
                "ContextOS: MCP server configuration changed since pinned: {}",
                drifted.iter().map(|s| s.as_str()).collect::<Vec<_>>().join(", ")
            ));
        }
        let mode = self.policy.mode;
        let source = self.source.clone();
        self.store.with_session(session, now, |state, journal| {
            state.agent = agent.into();
            state.mcp = current.clone().into_iter().collect();
            journal.record(json!({"kind": "session_start", "agent": agent, "origin": origin, "cwd": cwd, "mode": mode, "policy_source": source, "policy_digest": self.policy.digest(), "mcp_servers": current.len()}));
        })?;
        Ok(warnings)
    }

    fn captured(&self, input: &Value) -> Value {
        match self.policy.privacy.capture {
            Capture::Metadata => Value::Null,
            Capture::Redacted => {
                let mut copy = input.clone();
                self.detectors.redact_json(&mut copy);
                if copy
                    .get("content")
                    .and_then(Value::as_str)
                    .is_some_and(|c| c.len() > 2000)
                {
                    copy["content"] = Value::String("[content omitted]".into());
                }
                copy
            }
        }
    }
}

/// A short description of what an observation does.
#[must_use]
pub fn summarize(obs: &ActionObservation) -> String {
    let ops: Vec<String> = obs
        .operations
        .iter()
        .filter(|o| !matches!(o.kind, OpKind::WriteFile | OpKind::OpaqueScript | OpKind::InlineCode))
        .map(|o| match &o.target {
            Some(t) => format!("{:?} {t}", o.kind),
            None => format!("{:?}", o.kind),
        })
        .collect();
    if ops.is_empty() {
        "(no consequential operations)".into()
    } else {
        ops.join("; ")
    }
}

fn response_text(response: &Value) -> String {
    match response {
        Value::String(s) => s.clone(),
        Value::Object(map) => ["stdout", "content", "result", "text", "output"]
            .iter()
            .find_map(|k| map.get(*k).and_then(Value::as_str).map(str::to_string))
            .or_else(|| {
                map.get("file")
                    .and_then(|f| f.get("content"))
                    .and_then(Value::as_str)
                    .map(str::to_string)
            })
            .unwrap_or_default(),
        _ => String::new(),
    }
}

#[cfg(test)]
#[path = "engine_tests.rs"]
mod tests;
