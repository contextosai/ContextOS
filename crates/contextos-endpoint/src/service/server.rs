//! What the service does with a request, given who sent it. Transport-free: the
//! socket layer ([`super::net`]) authenticates the peer and frames the bytes.

use std::collections::{HashMap, VecDeque};
use std::fmt::Write as _;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Mutex, RwLock};

use serde::Serialize;
use serde_json::{Value, json};

use super::state::Protection;
use super::wire::{
    HookBody, MAX_SKEW_SECS, PROTOCOL, Refusal, Request, Response, RevokeBody, Role, Verb, decode_request,
};
use crate::engine::{Endpoint, PolicySource, load_policy};
use crate::observe::Machine;
use crate::policy::Policy;

/// The caller on the other end of the socket, as the operating system reports it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Peer {
    pub uid: u32,
    pub pid: Option<i32>,
}

/// How long a request id is remembered: past the skew on either side.
const REPLAY_WINDOW_SECS: u64 = 2 * MAX_SKEW_SECS + 1;
/// Request ids remembered at once per user; past this, that user's requests are
/// refused, not forgotten. Per user, so one user cannot lock the others out.
const MAX_REMEMBERED: usize = 50_000;
/// Sessions bound to one user at once, and how long an idle binding is kept.
const MAX_SESSIONS: usize = 10_000;
const SESSION_IDLE_SECS: u64 = 7 * 86_400;

// `loaded_at` reads as the time the policy was loaded.
#[allow(clippy::struct_field_names)]
struct Loaded {
    policy: Policy,
    source: PolicySource,
    fingerprint: String,
    loaded_at: u64,
}

#[derive(Debug, Default, Clone, Serialize)]
struct Counters {
    served: u64,
    refused: u64,
    last_sweep_at: Option<u64>,
    last_sweep_held: usize,
    last_sweep_error: Option<String>,
}

#[derive(Default)]
struct Remembered {
    ids: HashMap<String, u64>,
    order: VecDeque<(u64, String)>,
}

impl Remembered {
    /// Records `id`; false when it was seen within the window or there is no room.
    fn admit(&mut self, id: &str, now: u64) -> Result<(), Refusal> {
        while let Some((at, old)) = self.order.front() {
            if now.saturating_sub(*at) <= REPLAY_WINDOW_SECS {
                break;
            }
            self.ids.remove(old);
            self.order.pop_front();
        }
        if self.ids.contains_key(id) {
            return Err(Refusal::new("replayed", "this request id was already used"));
        }
        if self.ids.len() >= MAX_REMEMBERED {
            return Err(Refusal::new("busy", "too many requests to check for replay"));
        }
        self.ids.insert(id.into(), now);
        self.order.push_back((now, id.into()));
        Ok(())
    }
}

/// The running service's state.
pub struct Service {
    dir: PathBuf,
    uid: u32,
    executor_command: String,
    started_at: u64,
    loaded: RwLock<Loaded>,
    /// The user each agent session was first seen from.
    sessions: Mutex<HashMap<String, (u32, u64)>>,
    remembered: Mutex<HashMap<u32, Remembered>>,
    counters: Mutex<Counters>,
    /// Tickets the executor claimed and has not reported on.
    claimed: Mutex<HashMap<String, verbs::Claimed>>,
    /// Whether the state is protected from the agents' users, checked at start and
    /// on every tick.
    protection: RwLock<Protection>,
    /// The latest health checks, and the integrity check's last result.
    monitor: Mutex<monitor::Monitor>,
    stop: AtomicBool,
}

#[path = "monitor.rs"]
mod monitor;
#[path = "verbs.rs"]
mod verbs;

impl std::fmt::Debug for Service {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Service")
            .field("dir", &self.dir)
            .field("uid", &self.uid)
            .finish_non_exhaustive()
    }
}

/// What the policy files in `dir` are now: a change means the policy must be loaded
/// again.
#[must_use]
pub fn fingerprint(dir: &Path) -> String {
    let mut text = String::new();
    for name in ["policy.bundle.json", "trust.json", "policy.toml"] {
        let digest = std::fs::read(dir.join(name)).map_or_else(
            |e| format!("absent:{:?}", e.kind()),
            |b| contextos_contract::canonical::sha256_text(&String::from_utf8_lossy(&b)),
        );
        let _ = write!(text, "{name}={digest};");
    }
    contextos_contract::canonical::sha256_text(&text)
}

/// The state's protection for a service running as `uid` under `policy`.
fn protection(dir: &Path, uid: u32, policy: &Policy) -> Protection {
    let agents = policy.service.holders(Role::Agent, uid, policy.profile);
    Protection::check(dir, uid, policy.profile, &agents)
}

fn lock<T>(m: &Mutex<T>) -> std::sync::MutexGuard<'_, T> {
    m.lock().unwrap_or_else(std::sync::PoisonError::into_inner)
}

impl Service {
    /// The service for the state in `dir`, running as `uid`.
    #[must_use]
    pub fn new(dir: PathBuf, uid: u32, executor_command: String, now: u64) -> Self {
        let (policy, source) = load_policy(&dir);
        let fingerprint = fingerprint(&dir);
        let protection = protection(&dir, uid, &policy);
        Self {
            dir,
            uid,
            executor_command,
            started_at: now,
            loaded: RwLock::new(Loaded {
                policy,
                source,
                fingerprint,
                loaded_at: now,
            }),
            sessions: Mutex::new(HashMap::new()),
            remembered: Mutex::new(HashMap::new()),
            counters: Mutex::new(Counters::default()),
            claimed: Mutex::new(HashMap::new()),
            protection: RwLock::new(protection),
            monitor: Mutex::new(monitor::Monitor::default()),
            stop: AtomicBool::new(false),
        }
    }

    /// Whether the state is protected, as last checked.
    #[must_use]
    pub fn protection(&self) -> Protection {
        self.protection
            .read()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .clone()
    }

    /// The profile's guarantees as the service sees them: agent settings are the
    /// developer's, so integration posture is left to `ctx endpoint status`.
    fn guarantees(&self, policy: &Policy, source: &PolicySource, now: u64) -> Value {
        let protected_state = match self.protection() {
            Protection::Protected => Ok(()),
            Protection::Individual(reason) | Protection::Violated(reason) => Err(reason),
        };
        let facts = crate::guarantees::Facts {
            service_running: Some(true),
            protected_state: Some(protected_state),
            enrolled: crate::fleet::load_device(&self.dir).ok().map(|d| d.is_some()),
            integration: None,
            credentials_private: Some(crate::guarantees::credentials_private(policy, self.uid)),
            live: None,
        };
        serde_json::to_value(crate::guarantees::evaluate(policy, source, now, &facts)).unwrap_or(Value::Null)
    }

    fn check_protection(&self) {
        let checked = protection(&self.dir, self.uid, &self.read().policy);
        *self
            .protection
            .write()
            .unwrap_or_else(std::sync::PoisonError::into_inner) = checked;
    }

    fn read(&self) -> std::sync::RwLockReadGuard<'_, Loaded> {
        self.loaded.read().unwrap_or_else(std::sync::PoisonError::into_inner)
    }

    #[must_use]
    pub fn config(&self) -> super::ServiceConfig {
        self.read().policy.service.clone()
    }

    #[must_use]
    pub fn stopping(&self) -> bool {
        self.stop.load(Ordering::SeqCst)
    }

    pub fn request_stop(&self) {
        self.stop.store(true, Ordering::SeqCst);
    }

    /// The roles `uid` holds under the current policy.
    #[must_use]
    pub fn roles(&self, uid: u32) -> Vec<Role> {
        let loaded = self.read();
        [Role::Agent, Role::Approver, Role::Reconciler, Role::Admin]
            .into_iter()
            .filter(|r| {
                loaded
                    .policy
                    .service
                    .holders(*r, self.uid, loaded.policy.profile)
                    .contains(&uid)
            })
            .collect()
    }

    /// Answers one framed request from `peer`.
    pub fn handle(&self, peer: Peer, frame: &[u8], now: u64) -> Response {
        let response = match decode_request(frame) {
            Ok(request) => self.serve(peer, &request, now),
            Err((id, refusal)) => Response::refused(&id, refusal),
        };
        let mut counters = lock(&self.counters);
        if response.ok {
            counters.served += 1;
        } else {
            counters.refused += 1;
        }
        response
    }

    fn serve(&self, peer: Peer, request: &Request, now: u64) -> Response {
        let refuse = |r: Refusal| Response::refused(&request.id, r);
        if request.sent_at.abs_diff(now) > MAX_SKEW_SECS {
            return refuse(Refusal::new(
                "stale",
                "the request's time is too far from the service's",
            ));
        }
        let roles = self.roles(peer.uid);
        let role = request.verb.role();
        let allowed = match role {
            Role::Peer => !roles.is_empty(),
            role => roles.contains(&role),
        };
        if !allowed {
            return refuse(Refusal::new(
                "unauthorized",
                format!("user {} may not call {:?}", peer.uid, request.verb),
            ));
        }
        if let Err(r) = lock(&self.remembered)
            .entry(peer.uid)
            .or_default()
            .admit(&request.id, now)
        {
            return refuse(r);
        }
        let answer = match request.verb {
            Verb::Hook => self.hook(peer, &request.body, now),
            Verb::Health => Ok(self.health(peer, now)),
            Verb::Holds => self.holds(),
            Verb::Revoke => self.revoke(peer, &request.body, now),
            Verb::Sweep => self.sweep(now).map(|held| json!({"held": held})),
            Verb::Reload => Ok(json!({"reloaded": self.reload(now, true)})),
            Verb::Shutdown => {
                self.request_stop();
                Ok(json!({"stopping": true}))
            }
            Verb::ExecBegin => self.exec_begin(peer, &request.body, now),
            Verb::ExecEnd => self.exec_end(peer, &request.body, now),
            Verb::Reviews => self.reviews(&request.body),
            Verb::Approve => self.approve(peer, &request.body),
            Verb::Authorize => self.authorize(peer, &request.body),
            Verb::Reconcile => self.reconcile(peer, &request.body, now),
            Verb::Pause => self.pause(peer, &request.body, now),
            Verb::Resume => crate::pause::end(&self.dir, &self.read().policy, now)
                .map(|ended| json!({"resumed": ended}))
                .map_err(|e| Refusal::new("state_unwritable", e)),
        };
        match answer {
            Ok(body) => Response::ok(&request.id, body),
            Err(r) => refuse(r),
        }
    }

    /// Binds `session` to `uid` on first sight; refuses another user's session.
    fn bind_session(&self, session: &str, uid: u32, now: u64) -> Result<(), Refusal> {
        // An event without a session id names no session to protect; the probe
        // session is `ctx endpoint verify`'s, shared by every user who verifies.
        if session.is_empty() || session == crate::verification::PROBE_SESSION {
            return Ok(());
        }
        let mut sessions = lock(&self.sessions);
        let full = sessions.values().filter(|(owner, _)| *owner == uid).count() >= MAX_SESSIONS;
        match sessions.get_mut(session) {
            Some((owner, _)) if *owner != uid => {
                Err(Refusal::new("foreign_session", "this session belongs to another user"))
            }
            Some((_, seen)) => {
                *seen = now;
                Ok(())
            }
            None if full => Err(Refusal::new("busy", "too many sessions")),
            None => {
                sessions.insert(session.into(), (uid, now));
                Ok(())
            }
        }
    }

    /// The endpoint as `env` sees the machine, under the loaded policy.
    fn endpoint(&self, env: HashMap<String, String>) -> Endpoint {
        let loaded = self.read();
        // State that must be protected and is not decides nothing but reads.
        let source = match self.protection() {
            Protection::Violated(reason) => PolicySource::Invalid {
                reason: format!("the endpoint state is not protected: {reason}"),
            },
            _ => loaded.source.clone(),
        };
        Endpoint::assemble(
            self.dir.clone(),
            loaded.policy.clone(),
            source,
            Machine::from_env(self.dir.clone(), env),
            self.executor_command.clone(),
        )
    }

    fn hook(&self, peer: Peer, body: &Value, now: u64) -> Result<Value, Refusal> {
        let body: HookBody =
            serde_json::from_value(body.clone()).map_err(|e| Refusal::new("malformed", e.to_string()))?;
        if !crate::hook::AGENTS.contains(&body.agent.as_str()) {
            return Err(Refusal::new(
                "unsupported_agent",
                format!("no integration for {:?}", body.agent),
            ));
        }
        if !body.event.is_object() {
            return Err(Refusal::new("malformed", "the event is not an object"));
        }
        let session = crate::hook::session_of(&body.agent, &body.event);
        self.bind_session(session, peer.uid, now)?;
        let mut endpoint = self.endpoint(body.env);
        endpoint.machine.user = Some(peer.uid);
        let answer = crate::hook::answer_for(&body.agent, &endpoint, &body.event, now, "service");
        Ok(json!({"stdout": answer.stdout, "exit_code": answer.exit_code}))
    }

    fn holds(&self) -> Result<Value, Refusal> {
        let store = crate::store::Store::new(self.dir.clone());
        store
            .holds_checked()
            .map(|holds| json!({"holds": holds, "operations": store.operations()}))
            .map_err(|e| Refusal::new("state_unreadable", e))
    }

    fn pause(&self, peer: Peer, body: &Value, now: u64) -> Result<Value, Refusal> {
        let refused = |e: String| Refusal::new("refused", e);
        // One an approver signed is recorded as signed.
        if let Some(signed) = body.get("signed").filter(|s| !s.is_null()) {
            let pause: crate::pause::Pause =
                serde_json::from_value(signed.clone()).map_err(|e| Refusal::new("malformed", e.to_string()))?;
            crate::pause::record(&self.dir, &self.read().policy, &pause, now).map_err(refused)?;
            return Ok(json!({"paused": pause}));
        }
        let minutes = body["minutes"]
            .as_u64()
            .and_then(|m| u32::try_from(m).ok())
            .unwrap_or(0);
        let reason = body["reason"].as_str().unwrap_or_default();
        let by = format!("uid:{}", peer.uid);
        let policy = &self.read().policy;
        let pause = crate::pause::propose(policy, minutes, reason, &by, now).map_err(refused)?;
        crate::pause::record(&self.dir, policy, &pause, now).map_err(refused)?;
        Ok(json!({"paused": pause}))
    }

    fn revoke(&self, peer: Peer, body: &Value, now: u64) -> Result<Value, Refusal> {
        let body: RevokeBody =
            serde_json::from_value(body.clone()).map_err(|e| Refusal::new("malformed", e.to_string()))?;
        if body.id.trim().is_empty() {
            return Err(Refusal::new("malformed", "nothing to revoke"));
        }
        let by = format!(
            "uid:{}{}",
            peer.uid,
            if body.reason.is_empty() {
                String::new()
            } else {
                format!(" ({})", body.reason)
            }
        );
        crate::operator::revoke(&crate::store::Store::new(self.dir.clone()), &body.id, &by, now)
            .map(|revoked| json!({"revoked": revoked}))
            .map_err(|e| match e {
                crate::operator::Refused::Invalid(m) => Refusal::new("invalid", m),
                other => Refusal::new("state_unwritable", other.to_string()),
            })
    }

    /// The recovery sweep: claims whose executor no longer holds them, and claims
    /// past their deadline, become holds (or are dropped, per the profile). Returns
    /// how many holds it made.
    pub fn sweep(&self, now: u64) -> Result<usize, Refusal> {
        let endpoint = self.endpoint(HashMap::new());
        let result = endpoint
            .migrate_legacy()
            .and_then(|()| crate::health::recover(&endpoint.store, now, &|op| self.lease_held(op)));
        let mut counters = lock(&self.counters);
        counters.last_sweep_at = Some(now);
        match result {
            Ok(held) => {
                counters.last_sweep_held = held;
                counters.last_sweep_error = None;
                Ok(held)
            }
            Err(e) => {
                counters.last_sweep_error = Some(e.clone());
                Err(Refusal::new("state_unwritable", e))
            }
        }
    }

    /// Loads the policy again when its files changed (or always, when `force`).
    /// A policy that no longer verifies is loaded too, as [`PolicySource::Invalid`],
    /// so the service fails closed rather than keeping an older policy.
    pub fn reload(&self, now: u64, force: bool) -> bool {
        let current = fingerprint(&self.dir);
        if !force && current == self.read().fingerprint {
            return false;
        }
        let (policy, source) = load_policy(&self.dir);
        let mut loaded = self.loaded.write().unwrap_or_else(std::sync::PoisonError::into_inner);
        *loaded = Loaded {
            policy,
            source,
            fingerprint: current,
            loaded_at: now,
        };
        true
    }

    /// The timer's work: reload a changed policy, sweep when due, run the health
    /// checks, forget idle sessions.
    pub fn tick(&self, now: u64) {
        self.reload(now, false);
        self.check_protection();
        self.forget_claims(now);
        let every = self.config().sweep_secs.max(1);
        let due = lock(&self.counters)
            .last_sweep_at
            .is_none_or(|at| now.saturating_sub(at) >= every);
        // The health checks run with the sweep, not on every tick; a `health`
        // request runs them again.
        if due {
            let _ = self.sweep(now);
            self.check_health(now);
        }
        lock(&self.sessions).retain(|_, (_, seen)| now.saturating_sub(*seen) <= SESSION_IDLE_SECS);
    }

    #[must_use]
    pub fn health(&self, peer: Peer, now: u64) -> Value {
        let checks = self.check_health(now);
        let loaded = self.read();
        let source = match &loaded.source {
            PolicySource::Default => json!({"kind": "default"}),
            PolicySource::Local { path } => json!({"kind": "local", "path": path}),
            PolicySource::Signed {
                bundle_digest,
                valid_until,
                ..
            } => {
                json!({"kind": "signed", "bundle_digest": bundle_digest, "valid_until": valid_until})
            }
            PolicySource::Invalid { reason } => json!({"kind": "invalid", "reason": reason}),
        };
        let counters = lock(&self.counters).clone();
        let config = &loaded.policy.service;
        let sweep_overdue = counters
            .last_sweep_at
            .is_none_or(|at| now.saturating_sub(at) > config.sweep_secs.saturating_mul(2).max(5));
        json!({
            "service": "contextos-endpointd",
            "protocol": PROTOCOL,
            "version": crate::ANALYZER_VERSION,
            "pid": std::process::id(),
            "uid": self.uid,
            "started_at": self.started_at,
            "uptime_secs": now.saturating_sub(self.started_at),
            "profile": loaded.policy.profile,
            "required": config.required_under(loaded.policy.profile),
            "policy": {"source": source, "fingerprint": loaded.fingerprint, "loaded_at": loaded.loaded_at,
                "current": loaded.fingerprint == fingerprint(&self.dir)},
            "sweep": {"every_secs": config.sweep_secs, "last_at": counters.last_sweep_at,
                "last_held": counters.last_sweep_held, "last_error": counters.last_sweep_error,
                "overdue": sweep_overdue},
            "requests": {"served": counters.served, "refused": counters.refused},
            "sessions": lock(&self.sessions).len(),
            "state": self.protection().as_json(),
            "guarantees": self.guarantees(&loaded.policy, &loaded.source, now),
            "executing": lock(&self.claimed).len(),
            "caller": {"uid": peer.uid, "roles": self.roles(peer.uid)},
            "checks": checks,
            // The latest verification evidence, for `ctx` where the state is not
            // readable by the developer's account.
            "verification": {"synthetic": crate::verification::load(&self.dir, crate::verification::Kind::SyntheticHook),
                "live": crate::verification::load(&self.dir, crate::verification::Kind::LiveAgent)},
            "healthy": checks.healthy && counters.last_sweep_error.is_none() && !sweep_overdue
                && !matches!(loaded.source, PolicySource::Invalid { .. })
                && !matches!(self.protection(), Protection::Violated(_)),
        })
    }
}
