//! The endpoint-wide operation ledger: every allowed consequential operation from
//! its claim until its outcome is known, across sessions and process restarts.
//!
//! An operation is claimed before it can take effect: by the hook when it allows a
//! consequential call, and by the executor before it dispatches a ticket. The claim
//! names the operation's targets and a deadline. It is settled when the outcome is
//! reported. An operation past its deadline, interrupted, or ended in a way that
//! does not prove what it did becomes a [`Hold`], which only reconciliation with
//! evidence releases. Any session's next decision, `ctx endpoint status`, `holds`
//! and `recover` sweep the ledger, so an abandoned claim is found without its own
//! session coming back.
//!
//! Lifecycle, against the suggested one: `PROPOSED` and `AUTHORIZED` are the
//! decision (journalled); `CLAIMED` and `DISPATCHING` are ledger states;
//! `CONFIRMED_APPLIED`, `CONFIRMED_NOT_APPLIED` and `RECONCILED` are journal events
//! that remove the entry; `OUTCOME_UNKNOWN` is a hold. A shell command's exit code
//! does not establish what it did, so a failed consequential command is held, not
//! confirmed. Nothing here makes an arbitrary command run exactly once: the ledger
//! keeps a repeat from being silent while an earlier outcome is unresolved.
//!
//! Exclusive targets (see [`OpKind::exclusive`](crate::observation::OpKind::exclusive))
//! admit one in-flight operation at a time; a claim on one that another operation
//! holds is refused atomically under the ledger's lock. Targets are canonical
//! resource identities where the analysis resolved one, so aliases of one
//! repository or cluster share claims and holds.
//!
//! One tool call is one logical operation (its id is derived from the session and
//! the tool call). Each claim of it is an **attempt** with its own id and a
//! **generation**: the hook claims generation 0; the executor taking it over for
//! dispatch claims the next. A claim for a tool call that is already claimed is
//! the same event delivered again (the hook's claim stands, nothing is replaced) or
//! a duplicate (a second ticket, or a hook event while the executor runs it), which
//! is refused. Settling, holding and naming a grant require the attempt's id, so a
//! refused or stale attempt never settles the one that runs. A tool call that ended
//! (settled, held, refused or dropped) leaves a terminal record: delivering its
//! event again later is a replay and is refused.

use std::path::PathBuf;

use serde::{Deserialize, Serialize};

use crate::store::{Hold, Lock, Store, list, list_strict, safe, write_json};

pub const OPERATION_SCHEMA: &str = "contextos.endpoint.operation.v1";

/// How long a finished tool call is remembered, to refuse its event delivered again.
pub const TERMINAL_KEEP_SECS: u64 = 30 * 86_400;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum OperationState {
    /// Allowed by the hook; the agent runs it and reports back.
    Claimed,
    /// The executor authorized it and is running it.
    Dispatching,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Via {
    Hook,
    Executor,
}

/// A consequential operation whose outcome is not yet known.
// Independent flags of a persisted record, each with its own serde default.
#[allow(clippy::struct_excessive_bools)]
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Operation {
    pub id: String,
    pub session_id: String,
    pub tool_call_id: String,
    pub action_digest: String,
    /// Resources of its consequential operations (canonical identities where
    /// resolved), for holds.
    pub targets: Vec<String>,
    /// The same operations as policy names them (`origin/main`): holds recorded
    /// before identities named targets this way, and still match them.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub labels: Vec<String>,
    /// The targets no other operation may claim while this one is in flight.
    #[serde(default)]
    pub exclusive: Vec<String>,
    pub via: Via,
    pub state: OperationState,
    pub claimed_at: u64,
    /// After this, with no outcome reported, the operation is held as unknown.
    pub deadline: u64,
    /// The executor process running it.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub lease: Option<u32>,
    /// The execution grant it redeemed.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub grant: Option<String>,
    /// Run in the background: the agent's call returns before the command ends, so
    /// its outcome is never reported and the claim is held at its deadline.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub detached: bool,
    /// Claimed on an `ask`: it runs only if the person accepts at the agent's
    /// prompt, and a declined prompt reports nothing. The same session proposing the
    /// same action again supersedes it.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub asked: bool,
    /// What an asked claim becomes when nothing is reported by its deadline: a hold
    /// (managed and high-assurance profiles: acceptance and execution cannot be
    /// excluded), or dropped (individual profile, a weaker guarantee).
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub silence_holds: bool,
    /// This claim's attempt: required to settle, hold or rename it.
    #[serde(default)]
    pub attempt: String,
    /// 0 for the hook's claim; each takeover (the executor dispatching) adds one.
    #[serde(default)]
    pub generation: u64,
    /// The event carried no tool call id, so the id is derived from the action:
    /// a later identical command is a new call, not a replay, and leaves no
    /// terminal record.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub derived_id: bool,
}

/// How a tool call ended, kept so that its event delivered again is recognised.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Terminal {
    pub id: String,
    pub attempt: String,
    /// `completed`, `held`, `refused` or `dropped`.
    pub outcome: String,
    pub at: u64,
}

/// A fresh attempt id.
fn new_attempt() -> String {
    use std::sync::atomic::{AtomicU64, Ordering};
    static COUNTER: AtomicU64 = AtomicU64::new(0);
    let nanos = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |d| d.as_nanos());
    let seed = format!(
        "{nanos}\n{}\n{}",
        std::process::id(),
        COUNTER.fetch_add(1, Ordering::Relaxed)
    );
    let hash = contextos_contract::canonical::sha256_text(&seed);
    format!(
        "att-{}",
        hash.trim_start_matches("sha256:").get(..20).unwrap_or_default()
    )
}

impl Operation {
    /// Whether `self`, an unanswered proposal, gives way to a new proposal from
    /// `session`: a session's own asked claims do not block it (the person may have
    /// declined them, and Claude Code reports nothing then).
    #[must_use]
    pub fn yields_to(&self, session: &str) -> bool {
        self.asked && self.session_id == session
    }

    /// Whether `self` is an earlier unanswered proposal of the same action in the
    /// same session, which a new proposal of it replaces.
    #[must_use]
    pub fn superseded_by(&self, session: &str, action_digest: &str) -> bool {
        self.yields_to(session) && self.action_digest == action_digest
    }
}

/// What a person found an operation with an unknown outcome did, with the evidence
/// they checked. Once approvers are listed it must be signed by one of them: the
/// reconciling authority is a person's key, not access to the state directory.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Reconciliation {
    pub hold: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub operation: Option<String>,
    pub action_digest: String,
    /// `applied` or `not_applied`.
    pub outcome: String,
    pub evidence: String,
    pub by: String,
    pub at: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub kid: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub signature: Option<String>,
}

/// Why a claim was refused.
#[derive(Debug, Clone, PartialEq)]
pub enum Conflict {
    /// Another operation in flight holds one of its exclusive targets.
    InFlight(Operation),
    /// One of its targets is held with an unknown outcome.
    Held(Hold),
    /// The same tool call is claimed by an attempt this one may not replace: its
    /// event delivered again while the executor runs it, or a second ticket.
    Duplicate(Operation),
    /// The same tool call already ended: delivering it again is a replay.
    Replayed(Terminal),
}

impl Conflict {
    /// The decision reason this conflict adds.
    #[must_use]
    pub fn reason(&self) -> (&'static str, String) {
        match self {
            Self::InFlight(o) => (
                "operation_in_progress",
                format!(
                    "{} is in progress in session {} and has not reported its outcome",
                    o.exclusive.join(", "),
                    o.session_id
                ),
            ),
            Self::Held(h) => (
                "prior_outcome_unknown",
                format!(
                    "an earlier {} has no known outcome (hold {}); reconcile it before repeating",
                    h.targets.join(", "),
                    h.id
                ),
            ),
            Self::Duplicate(o) => (
                "duplicate_delivery",
                format!(
                    "tool call {} of session {} is already claimed (attempt {}, generation {}); one tool call runs once",
                    o.tool_call_id, o.session_id, o.attempt, o.generation
                ),
            ),
            Self::Replayed(t) => (
                "replayed_tool_call",
                format!(
                    "tool call {} already ended ({}); one tool call runs once",
                    t.id, t.outcome
                ),
            ),
        }
    }

    /// Whether `[rules] unknown_outcome = "allow"` waives it: unknown outcomes and
    /// exclusivity, never a duplicate or replay of one tool call.
    #[must_use]
    pub fn waivable(&self) -> bool {
        matches!(self, Self::InFlight(_) | Self::Held(_))
    }
}

/// The ledger identifier of a session's tool call.
#[must_use]
pub fn operation_id(session: &str, tool_call_id: &str) -> String {
    let hash = contextos_contract::canonical::sha256_text(&format!("{session}\n{tool_call_id}"));
    format!(
        "op-{}",
        hash.trim_start_matches("sha256:").get(..24).unwrap_or_default()
    )
}

impl Store {
    fn ledger_dir(&self) -> PathBuf {
        self.dir.join("operations")
    }

    fn operation_path(&self, id: &str) -> PathBuf {
        self.ledger_dir().join(format!("{}.json", safe(id)))
    }

    fn terminal_path(&self, id: &str) -> PathBuf {
        self.dir.join("operations-ended").join(format!("{}.json", safe(id)))
    }

    /// How the tool call `id` ended, if it did; an unreadable record is an error.
    pub fn terminal_checked(&self, id: &str) -> Result<Option<Terminal>, String> {
        crate::store::read_json(&self.terminal_path(id))
    }

    /// [`Self::terminal_checked`], with an unreadable record as none.
    #[must_use]
    pub fn terminal(&self, id: &str) -> Option<Terminal> {
        self.terminal_checked(id).ok().flatten()
    }

    /// Records how `op` ended, then removes its claim. Called under the ledger lock.
    fn end_locked(&self, op: &Operation, outcome: &str, now: u64) -> Result<(), String> {
        if !op.derived_id {
            let terminal = Terminal {
                id: op.id.clone(),
                attempt: op.attempt.clone(),
                outcome: outcome.into(),
                at: now,
            };
            write_json(&self.terminal_path(&op.id), &terminal)?;
        }
        match std::fs::remove_file(self.operation_path(&op.id)) {
            Ok(()) => Ok(()),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(()),
            Err(e) => Err(format!("operation {}: {e}", op.id)),
        }
    }

    /// The claim `id` if it is `attempt`'s; `Ok(None)` when another attempt holds it
    /// or there is none.
    fn own_locked(&self, id: &str, attempt: &str) -> Result<Option<Operation>, String> {
        let current: Option<Operation> = crate::store::read_json(&self.operation_path(id))?;
        Ok(current.filter(|o| o.attempt == attempt))
    }

    /// Every operation in flight that could be read, from every session.
    #[must_use]
    pub fn operations(&self) -> Vec<Operation> {
        list(&self.ledger_dir())
    }

    /// Every operation in flight, or an error when any cannot be read.
    pub fn operations_checked(&self) -> Result<Vec<Operation>, String> {
        list_strict(&self.ledger_dir())
    }

    /// Claims `op` unless, under the ledger's lock, its tool call already ended or
    /// is claimed by an attempt it may not replace, another in-flight operation
    /// holds one of its exclusive targets, or one of its targets is held:
    /// `Ok(Err(conflict))` says which. With `waive`, the last two (the only
    /// [waivable](Conflict::waivable) ones) do not refuse the claim: it is recorded
    /// all the same, so a duplicate of it is still recognised. On success returns
    /// the claim as recorded, with its attempt id: the hook's own claim when the
    /// same event arrives again, or a new attempt (the next generation when the
    /// executor takes the hook's claim over for dispatch).
    pub fn claim_operation(&self, op: &Operation, waive: bool) -> Result<Result<Operation, Conflict>, String> {
        let _lock = Lock::acquire(&self.ledger_dir())?;
        if let Some(ended) = self.terminal_checked(&op.id)? {
            return Ok(Err(Conflict::Replayed(ended)));
        }
        let mut op = op.clone();
        let current: Option<Operation> = crate::store::read_json(&self.operation_path(&op.id))?;
        if let Some(current) = current {
            let same = current.action_digest == op.action_digest;
            match (op.via, current.via) {
                (Via::Hook, Via::Hook) if same => return Ok(Ok(current)),
                (Via::Executor, Via::Hook) if same => {
                    op.generation = current.generation + 1;
                    op.derived_id = current.derived_id;
                }
                _ => return Ok(Err(Conflict::Duplicate(current))),
            }
        }
        if !waive {
            // Claims recorded before identities name exclusive targets by label.
            let mine = |t: &String| op.exclusive.contains(t) || op.labels.contains(t);
            if let Some(other) = self
                .operations_checked()?
                .into_iter()
                .find(|o| o.id != op.id && !o.yields_to(&op.session_id) && o.exclusive.iter().any(mine))
            {
                return Ok(Err(Conflict::InFlight(other)));
            }
            if let Some(hold) = self.holds_checked()?.into_iter().find(|h| {
                h.operation.as_deref() != Some(op.id.as_str())
                    && h.targets
                        .iter()
                        .any(|t| op.targets.contains(t) || op.labels.contains(t))
            }) {
                return Ok(Err(Conflict::Held(hold)));
            }
        }
        op.attempt = new_attempt();
        write_json(&self.operation_path(&op.id), &op)?;
        // Earlier unanswered proposals of the same action in this session are
        // superseded by this one, and end as such (their event delivered again is a
        // replay). Where unanswered prompts are held, they stay: the earlier one may
        // have been accepted and run without a report.
        for old in self.operations_checked()? {
            if old.id != op.id && old.superseded_by(&op.session_id, &op.action_digest) && !old.silence_holds {
                // Failing to end it is safe: it stays claimed, and is dropped (or
                // held) at its deadline. The new claim stands either way.
                let _ = self.end_locked(&old, "superseded", op.claimed_at);
            }
        }
        Ok(Ok(op))
    }

    /// Names the grant `attempt` redeemed on its claim; `false` if the claim is no
    /// longer that attempt's.
    pub fn name_grant(&self, id: &str, attempt: &str, grant: &str) -> Result<bool, String> {
        let _lock = Lock::acquire(&self.ledger_dir())?;
        let Some(mut op) = self.own_locked(id, attempt)? else {
            return Ok(false);
        };
        op.grant = Some(grant.into());
        write_json(&self.operation_path(id), &op).map(|()| true)
    }

    /// Records `op` as it is, without checking conflicts: for claims that already
    /// exist (pending actions from before the ledger).
    pub fn record_operation(&self, op: &Operation) -> Result<(), String> {
        let _lock = Lock::acquire(&self.ledger_dir())?;
        let mut op = op.clone();
        if op.attempt.is_empty() {
            op.attempt = new_attempt();
        }
        write_json(&self.operation_path(&op.id), &op)
    }

    /// The operation `id`, if in flight.
    #[must_use]
    pub fn operation(&self, id: &str) -> Option<Operation> {
        crate::store::read_json(&self.operation_path(id)).ok().flatten()
    }

    /// Ends `attempt`'s claim on `id` with `outcome` (`completed`, `refused`);
    /// `false` if there was none or another attempt holds it now.
    pub fn settle_operation(&self, id: &str, attempt: &str, outcome: &str, now: u64) -> Result<bool, String> {
        let _lock = Lock::acquire(&self.ledger_dir())?;
        match self.own_locked(id, attempt)? {
            Some(op) => self.end_locked(&op, outcome, now).map(|()| true),
            None => Ok(false),
        }
    }

    /// Holds `op` (its attempt) with an unknown outcome. The hold is written before
    /// the claim is removed: if it cannot be, the claim stays and a later sweep
    /// tries again, so an unknown outcome is never silently dropped. An attempt that
    /// no longer holds the claim cannot hold it.
    pub fn hold_operation(&self, op: &Operation, reason: &str, now: u64) -> Result<Hold, String> {
        let _lock = Lock::acquire(&self.ledger_dir())?;
        match self.own_locked(&op.id, &op.attempt)? {
            Some(current) => self.hold_locked(&current, reason, now),
            None => Err(format!("operation {} is not held by attempt {}", op.id, op.attempt)),
        }
    }

    fn hold_locked(&self, op: &Operation, reason: &str, now: u64) -> Result<Hold, String> {
        // Named for the operation: a sweep that retries after a failed removal
        // rewrites the same hold rather than adding a second one.
        let hold = Hold {
            id: format!("hold_{}", op.id.trim_start_matches("op-")),
            session_id: op.session_id.clone(),
            action_digest: op.action_digest.clone(),
            targets: op.targets.clone(),
            reason: reason.into(),
            at: now,
            operation: Some(op.id.clone()),
        };
        self.hold(&hold)?;
        self.end_locked(op, "held", now)?;
        Ok(hold)
    }

    /// Holds every operation past its deadline, from any session; returns the new
    /// holds. An operation whose hold cannot be written stays claimed, and the error
    /// is returned after the others are processed.
    pub fn recover(&self, now: u64) -> Result<Vec<Hold>, String> {
        let _lock = Lock::acquire(&self.ledger_dir())?;
        self.prune_terminals(now);
        let mut holds = Vec::new();
        let mut failed = None;
        for op in self.operations_checked()?.into_iter().filter(|o| now > o.deadline) {
            if op.asked && !op.silence_holds {
                // Declined, or accepted and silent: the individual profile drops it.
                if let Err(e) = self.end_locked(&op, "dropped", now) {
                    failed = Some(e);
                }
                continue;
            }
            let reason = if op.asked {
                "neither the permission prompt's answer nor an outcome was reported: it may have run"
            } else {
                "no outcome reported"
            };
            match self.hold_locked(&op, reason, now) {
                Ok(hold) => holds.push(hold),
                Err(e) => failed = Some(e),
            }
        }
        match failed {
            Some(e) if holds.is_empty() => Err(e),
            _ => Ok(holds),
        }
    }

    /// Holds, before their deadline, the claims `abandoned` names a reason for (an
    /// executor that is gone can no longer report their outcome). Each is held as
    /// the attempt it was read as, so a claim taken over meanwhile is not touched.
    pub fn hold_abandoned(
        &self,
        now: u64,
        abandoned: impl Fn(&Operation) -> Option<String>,
    ) -> Result<Vec<Hold>, String> {
        let _lock = Lock::acquire(&self.ledger_dir())?;
        let mut holds = Vec::new();
        let mut failed = None;
        for op in self.operations_checked()? {
            if let Some(reason) = abandoned(&op) {
                match self.hold_locked(&op, &reason, now) {
                    Ok(hold) => holds.push(hold),
                    Err(e) => failed = Some(e),
                }
            }
        }
        match failed {
            Some(e) if holds.is_empty() => Err(e),
            _ => Ok(holds),
        }
    }

    /// Removes terminal records older than [`TERMINAL_KEEP_SECS`], at most once a
    /// day. A tool call's event delivered again after that is no longer recognised
    /// as a replay; Claude Code does not deliver events that late.
    fn prune_terminals(&self, now: u64) {
        let dir = self.dir.join("operations-ended");
        let marker = dir.join(".pruned");
        let last = std::fs::read_to_string(&marker)
            .ok()
            .and_then(|t| t.trim().parse::<u64>().ok());
        if last.is_some_and(|at| at <= now && now - at < 86_400) {
            return;
        }
        for ended in list::<Terminal>(&dir) {
            if now.saturating_sub(ended.at) > TERMINAL_KEEP_SECS {
                let _ = std::fs::remove_file(self.terminal_path(&ended.id));
            }
        }
        let _ = std::fs::create_dir_all(&dir).and_then(|()| std::fs::write(&marker, now.to_string()));
    }

    /// Releases the hold `rec` names, after checking the reconciliation is for it,
    /// carries evidence and is signed by a listed approver when any are listed. The
    /// record is kept under `reconciled/`.
    pub fn reconcile(&self, rec: &Reconciliation) -> Result<Hold, String> {
        let hold = self
            .holds()
            .into_iter()
            .find(|h| h.id == rec.hold)
            .ok_or_else(|| format!("no hold {}", rec.hold))?;
        if hold.action_digest != rec.action_digest || hold.operation != rec.operation {
            return Err("the reconciliation is for another operation".into());
        }
        if !matches!(rec.outcome.as_str(), "applied" | "not_applied") {
            return Err("the outcome is `applied` or `not_applied`".into());
        }
        if rec.evidence.trim().is_empty() {
            return Err("a reconciliation needs the evidence that was checked".into());
        }
        if !crate::approver::reconciliation_valid(rec, &self.approvers()) {
            return Err("approvers are listed: the reconciliation must be signed by one (--signer)".into());
        }
        write_json(
            &self.dir.join("reconciled").join(format!("{}.json", safe(&rec.hold))),
            rec,
        )?;
        if !self.release(&rec.hold) {
            return Err(format!("hold {} could not be released", rec.hold));
        }
        Ok(hold)
    }

    /// Exclusive targets claimed by in-flight operations other than `except`, and
    /// other than `session`'s own unanswered proposals.
    pub fn in_flight(&self, except: &str, session: &str) -> Result<Vec<String>, String> {
        Ok(self
            .operations_checked()?
            .into_iter()
            .filter(|o| o.id != except && !o.yields_to(session))
            .flat_map(|o| o.exclusive)
            .collect())
    }
}

#[cfg(test)]
#[path = "ledger_tests.rs"]
mod tests;
