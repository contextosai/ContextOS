//! What the hook does with an allowed decision: uses the approval it relied on,
//! claims the operation in the ledger and, when the policy routes the command,
//! issues the executor's ticket with its execution grant.

use std::path::Path;

use serde_json::{Value, json};

use crate::approval::Approval;
use crate::decide::{Decision, TaskAuthorization};
use crate::engine::{Endpoint, fresh_id};
use crate::executor::{Route, Ticket};
use crate::grant::{Binding, ExecutionGrant};
use crate::ledger::{Operation, OperationState, Via, operation_id};
use crate::obligation::obligations;
use crate::observation::{ActionObservation, OpKind, ToolKind};
use crate::observe::ToolCall;
use crate::policy::Verdict;
use crate::store::{Journal, SessionState, read_json, safe, write_json};

impl Endpoint {
    /// Uses up `approval`, the one the decision was taken with, and returns it; when
    /// another decision used it first, it no longer counts and the decision says so.
    pub(crate) fn use_approval(&self, approval: Option<Approval>, decision: &mut Decision) -> Option<Approval> {
        let used = approval.filter(|a| self.store.consume(a));
        if used.is_none() {
            decision.reasons.retain(|r| r.code != "approved");
            decision.verdict = decision
                .reasons
                .iter()
                .map(|r| r.verdict)
                .max()
                .unwrap_or(Verdict::Allow);
            decision.add(
                "approval_used",
                Verdict::Ask,
                "the approval of this action was already used",
            );
        }
        used
    }

    /// Why a call of the executor may not run here: its ticket was issued to another
    /// session, or does not exist. A ticket is not a bearer capability.
    pub(crate) fn foreign_ticket(&self, obs: &ActionObservation, call: &ToolCall) -> Option<String> {
        let command = call.input.get("command").and_then(Value::as_str)?;
        if obs.tool_kind != ToolKind::Shell || !self.runs_executor(command) {
            return None;
        }
        let words: Vec<&str> = command.split_whitespace().collect();
        let id = words
            .iter()
            .position(|w| *w == "--ticket")
            .and_then(|i| words.get(i + 1))?;
        let path = self.store.dir.join("tickets").join(format!("{}.json", safe(id)));
        match read_json::<Ticket>(&path) {
            Ok(Some(t)) if t.session_id == call.session_id => None,
            Ok(Some(_)) => Some(format!("ticket {id} was issued to another session")),
            _ => Some(format!("ticket {id} does not exist or was already used")),
        }
    }

    /// [`Self::migrate_all_pending`], for `ctx endpoint holds` and `recover`.
    pub fn migrate_legacy(&self) -> Result<(), String> {
        self.migrate_all_pending()
    }

    /// Moves every session's pending actions from before the ledger into it, once.
    /// Migrated claims keep their original time, so an abandoned one is held by the
    /// next sweep.
    pub(crate) fn migrate_all_pending(&self) -> Result<(), String> {
        let marker = self.store.dir.join("operations").join(".migrated-v1");
        if marker.exists() {
            return Ok(());
        }
        let sessions = self.store.dir.join("sessions");
        if let Ok(entries) = std::fs::read_dir(&sessions) {
            for entry in entries.flatten() {
                let has_pending = read_json::<SessionState>(&entry.path().join("state.json"))
                    .ok()
                    .flatten()
                    .is_some_and(|s| !s.pending.is_empty());
                if has_pending {
                    let session = entry.file_name().to_string_lossy().into_owned();
                    self.store
                        .with_session(&session, 0, |state, journal| self.migrate_pending(state, journal))?;
                }
            }
        }
        std::fs::create_dir_all(marker.parent().unwrap_or(&sessions)).map_err(|e| e.to_string())?;
        std::fs::write(&marker, b"pending actions moved to the operation ledger\n").map_err(|e| e.to_string())
    }

    /// Moves a session's pending actions from before the ledger into it.
    pub(crate) fn migrate_pending(&self, state: &mut SessionState, journal: &mut Journal) {
        let stale_after = crate::engine::PENDING_TIMEOUT_SECS.max(self.policy.executor.timeout_secs + 60);
        for p in std::mem::take(&mut state.pending) {
            let op = Operation {
                id: operation_id(&state.session_id, &p.tool_call_id),
                session_id: state.session_id.clone(),
                tool_call_id: p.tool_call_id,
                action_digest: p.action_digest,
                exclusive: Vec::new(),
                targets: p.targets,
                labels: Vec::new(),
                via: Via::Hook,
                state: OperationState::Claimed,
                claimed_at: p.at,
                deadline: p.at + stale_after,
                lease: None,
                grant: None,
                detached: false,
                asked: false,
                silence_holds: false,
                attempt: String::new(),
                generation: 0,
                derived_id: false,
            };
            if let Err(e) = self.store.record_operation(&op) {
                journal.record(json!({"kind": "migration_failed", "operation": op.id, "error": e}));
                state.pending.push(crate::store::Pending {
                    tool_call_id: op.tool_call_id,
                    action_digest: op.action_digest,
                    targets: op.targets,
                    at: op.claimed_at,
                });
            }
        }
    }

    /// Rewrites a shell call to run through the executor, when the policy routes it.
    /// An approval the decision used travels as the ticket's execution grant.
    #[allow(clippy::too_many_arguments)]
    pub(crate) fn route(
        &self,
        obs: &ActionObservation,
        call: &ToolCall,
        tool_call_id: &str,
        decision: &Decision,
        used: Option<&Approval>,
        authorization: Option<&TaskAuthorization>,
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
        // A call of the executor itself is not wrapped in another ticket: its own
        // ticket is judged when it runs.
        if self.runs_executor(command) {
            return Ok(None);
        }
        let cwd = Path::new(&call.cwd);
        let policy_digest = obs.provenance.policy_digest.clone().unwrap_or_default();
        let resolution_digest = obs.resolution_digest();
        let grant = used.map(|approval| {
            let binding = Binding {
                requested_by: &call.agent,
                session_id: &call.session_id,
                tool_call_id: Some(tool_call_id),
                action_digest: &obs.action_digest,
                resolution_digest: &resolution_digest,
                policy_digest: &policy_digest,
                authorization: authorization.map(|a| a.id.as_str()),
            };
            ExecutionGrant::issue(approval.clone(), &binding, obligations(decision), now)
        });
        let ticket = Ticket {
            id: fresh_id("tkt"),
            session_id: call.session_id.clone(),
            tool_call_id: Some(tool_call_id.into()),
            command: command.into(),
            cwd: call.cwd.clone(),
            action_digest: obs.action_digest.clone(),
            resolution_digest,
            targets: obs
                .operations
                .iter()
                .filter(|o| o.kind.consequential())
                .filter_map(|o| o.resource().map(String::from))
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
                .roots(cwd, self.machine.home.as_deref(), self.machine.tmpdir().as_deref())
                .iter()
                .map(|p| p.to_string_lossy().into_owned())
                .collect(),
            expires_at: now + self.policy.executor.ticket_ttl_secs,
            policy_digest,
            review: decision.verdict == Verdict::Ask,
            // Carries no authority; `false` so an older executor never honours it.
            approved: false,
            grant,
            attempt: None,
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
}

/// The ledger entry for `obs`, proposed as `tool_call_id` in `session`.
pub(crate) fn operation(
    obs: &ActionObservation,
    session: &str,
    tool_call_id: &str,
    via: Via,
    deadline: u64,
    now: u64,
) -> Operation {
    let targets = |exclusive: bool| -> Vec<String> {
        obs.operations
            .iter()
            .filter(|o| o.kind.consequential() && (!exclusive || o.kind.exclusive()))
            .filter_map(|o| o.resource().map(String::from))
            .collect()
    };
    Operation {
        id: operation_id(session, tool_call_id),
        session_id: session.into(),
        tool_call_id: tool_call_id.into(),
        action_digest: obs.action_digest.clone(),
        targets: targets(false),
        labels: obs
            .operations
            .iter()
            .filter(|o| o.kind.consequential())
            .filter_map(|o| o.target.clone())
            .filter(|t| obs.operations.iter().all(|o| o.identity.as_deref() != Some(t)))
            .collect(),
        exclusive: targets(true),
        via,
        state: match via {
            Via::Hook => OperationState::Claimed,
            Via::Executor => OperationState::Dispatching,
        },
        claimed_at: now,
        deadline,
        lease: (via == Via::Executor).then(std::process::id),
        grant: None,
        detached: false,
        asked: false,
        silence_holds: false,
        attempt: String::new(),
        generation: 0,
        derived_id: false,
    }
}
