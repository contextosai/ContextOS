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
//! holds is refused atomically under the ledger's lock.

use std::path::PathBuf;

use serde::{Deserialize, Serialize};

use crate::store::{Hold, Lock, Store, list, list_strict, safe, write_json};

pub const OPERATION_SCHEMA: &str = "contextos.endpoint.operation.v1";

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
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Operation {
    pub id: String,
    pub session_id: String,
    pub tool_call_id: String,
    pub action_digest: String,
    /// Targets of its consequential operations, for holds.
    pub targets: Vec<String>,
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
    /// same action again supersedes it, and at its deadline it is dropped, not held.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub asked: bool,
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
        }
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

    /// Every operation in flight that could be read, from every session.
    #[must_use]
    pub fn operations(&self) -> Vec<Operation> {
        list(&self.ledger_dir())
    }

    /// Every operation in flight, or an error when any cannot be read.
    pub fn operations_checked(&self) -> Result<Vec<Operation>, String> {
        list_strict(&self.ledger_dir())
    }

    /// Records `op` (replacing its own earlier claim) unless, under the ledger's
    /// lock, another in-flight operation holds one of its exclusive targets or one of
    /// its targets is held: `Ok(Err(conflict))` says which. Checking holds here
    /// closes the gap between a decision reading holds and its claim.
    pub fn claim_operation(&self, op: &Operation) -> Result<Result<(), Conflict>, String> {
        let _lock = Lock::acquire(&self.ledger_dir())?;
        if let Some(other) = self.operations_checked()?.into_iter().find(|o| {
            o.id != op.id && !o.yields_to(&op.session_id) && o.exclusive.iter().any(|t| op.exclusive.contains(t))
        }) {
            return Ok(Err(Conflict::InFlight(other)));
        }
        if let Some(hold) = self.holds_checked()?.into_iter().find(|h| {
            h.operation.as_deref() != Some(op.id.as_str()) && h.targets.iter().any(|t| op.targets.contains(t))
        }) {
            return Ok(Err(Conflict::Held(hold)));
        }
        write_json(&self.operation_path(&op.id), op)?;
        // Earlier unanswered proposals of the same action in this session are
        // superseded by this one.
        for old in self.operations_checked()? {
            if old.id != op.id && old.superseded_by(&op.session_id, &op.action_digest) {
                let _ = std::fs::remove_file(self.operation_path(&old.id));
            }
        }
        Ok(Ok(()))
    }

    /// Records `op` as it is, without checking conflicts: for claims that already
    /// exist (pending actions from before the ledger).
    pub fn record_operation(&self, op: &Operation) -> Result<(), String> {
        let _lock = Lock::acquire(&self.ledger_dir())?;
        write_json(&self.operation_path(&op.id), op)
    }

    /// The operation `id`, if in flight.
    #[must_use]
    pub fn operation(&self, id: &str) -> Option<Operation> {
        crate::store::read_json(&self.operation_path(id)).ok().flatten()
    }

    /// Removes a settled operation; `false` if there was none.
    pub fn settle_operation(&self, id: &str) -> Result<bool, String> {
        let _lock = Lock::acquire(&self.ledger_dir())?;
        match std::fs::remove_file(self.operation_path(id)) {
            Ok(()) => Ok(true),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(false),
            Err(e) => Err(format!("operation {id}: {e}")),
        }
    }

    /// Holds `op` with an unknown outcome. The hold is written before the claim is
    /// removed: if it cannot be, the claim stays and a later sweep tries again, so
    /// an unknown outcome is never silently dropped.
    pub fn hold_operation(&self, op: &Operation, reason: &str, now: u64) -> Result<Hold, String> {
        let _lock = Lock::acquire(&self.ledger_dir())?;
        self.hold_locked(op, reason, now)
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
        match std::fs::remove_file(self.operation_path(&op.id)) {
            Ok(()) => Ok(hold),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(hold),
            Err(e) => Err(format!("operation {}: {e}", op.id)),
        }
    }

    /// Holds every operation past its deadline, from any session; returns the new
    /// holds. An operation whose hold cannot be written stays claimed, and the error
    /// is returned after the others are processed.
    pub fn recover(&self, now: u64) -> Result<Vec<Hold>, String> {
        let _lock = Lock::acquire(&self.ledger_dir())?;
        let mut holds = Vec::new();
        let mut failed = None;
        for op in self.operations_checked()?.into_iter().filter(|o| now > o.deadline) {
            if op.asked {
                // Never accepted, or accepted and silent: nothing says it ran.
                if let Err(e) = std::fs::remove_file(self.operation_path(&op.id))
                    && e.kind() != std::io::ErrorKind::NotFound
                {
                    failed = Some(format!("operation {}: {e}", op.id));
                }
                continue;
            }
            match self.hold_locked(&op, "no outcome reported", now) {
                Ok(hold) => holds.push(hold),
                Err(e) => failed = Some(e),
            }
        }
        match failed {
            Some(e) if holds.is_empty() => Err(e),
            _ => Ok(holds),
        }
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
mod tests {
    use super::*;

    fn store(name: &str) -> Store {
        let dir = std::env::temp_dir().join(format!("contextos-ledger-{name}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        Store::new(dir)
    }

    fn op(session: &str, call: &str, target: &str, deadline: u64) -> Operation {
        Operation {
            id: operation_id(session, call),
            session_id: session.into(),
            tool_call_id: call.into(),
            action_digest: "sha256:a".into(),
            targets: vec![target.into()],
            exclusive: vec![target.into()],
            via: Via::Hook,
            state: OperationState::Claimed,
            claimed_at: 1,
            deadline,
            lease: None,
            grant: None,
            detached: false,
            asked: false,
        }
    }

    #[test]
    fn exclusive_targets_admit_one_operation_across_sessions() {
        let s = store("exclusive");
        assert!(s.claim_operation(&op("s1", "a", "origin/main", 100)).unwrap().is_ok());
        // The same operation may renew its own claim.
        assert!(s.claim_operation(&op("s1", "a", "origin/main", 200)).unwrap().is_ok());
        let other = s.claim_operation(&op("s2", "b", "origin/main", 100)).unwrap();
        assert!(matches!(other, Err(Conflict::InFlight(o)) if o.session_id == "s1"));
        assert!(s.claim_operation(&op("s2", "c", "origin/dev", 100)).unwrap().is_ok());
        assert_eq!(s.in_flight(&operation_id("s2", "x"), "s2").unwrap().len(), 2);
    }

    #[test]
    fn concurrent_claims_on_one_target_admit_one() {
        let s = store("race");
        let threads: Vec<_> = (0..8)
            .map(|i| {
                let s = s.clone();
                std::thread::spawn(move || {
                    s.claim_operation(&op(&format!("s{i}"), "a", "prod", 100))
                        .unwrap()
                        .is_ok()
                })
            })
            .collect();
        let won = threads.into_iter().map(|t| t.join().unwrap()).filter(|w| *w).count();
        assert_eq!(won, 1);
    }

    #[test]
    fn abandoned_claims_become_holds_from_any_session() {
        let s = store("recover");
        s.claim_operation(&op("s1", "a", "prod", 100)).unwrap().unwrap();
        s.claim_operation(&op("s1", "b", "staging", 500)).unwrap().unwrap();
        assert_eq!(s.recover(50).unwrap().len(), 0, "nothing past its deadline");
        let holds = s.recover(101).unwrap();
        assert_eq!(holds.len(), 1);
        assert_eq!(holds[0].targets, vec!["prod".to_string()]);
        assert_eq!(holds[0].operation.as_deref(), Some(operation_id("s1", "a").as_str()));
        assert_eq!(s.operations().len(), 1);
        // A new store over the same directory (a restart) sees the same state.
        let restarted = Store::new(s.dir.clone());
        assert_eq!(restarted.holds().len(), 1);
        assert_eq!(restarted.operations().len(), 1);
    }

    #[test]
    fn a_hold_that_cannot_be_written_keeps_the_claim() {
        use std::os::unix::fs::PermissionsExt;
        let s = store("unwritable");
        s.claim_operation(&op("s1", "a", "prod", 100)).unwrap().unwrap();
        std::fs::create_dir_all(s.dir.join("holds")).unwrap();
        let holds = s.dir.join("holds");
        std::fs::set_permissions(&holds, std::fs::Permissions::from_mode(0o500)).unwrap();
        // Permissions do not bind root; nothing to show there.
        let bound = std::fs::write(holds.join("probe"), "").is_err();
        let result = s.recover(101);
        std::fs::set_permissions(&holds, std::fs::Permissions::from_mode(0o700)).unwrap();
        if bound {
            assert!(result.is_err());
            assert_eq!(s.operations().len(), 1, "the claim is not dropped");
        }
        assert_eq!(s.recover(102).unwrap().len(), usize::from(bound));
        assert_eq!(s.operations().len(), 0);
    }
}
