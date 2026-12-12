//! The service's verbs that change state for a caller: the executor's claim and
//! report, and a person's approvals, authorizations and reconciliations. With the
//! state owned by the service's identity, these are the only way an agent's user
//! changes it, and each is checked against the caller's role.

use std::collections::HashMap;

use base64::Engine;
use serde_json::{Value, json};

use super::Service;
use super::lock;
use crate::approval::Approval;
use crate::decide::TaskAuthorization;
use crate::executor::{ExecutorConfig, Ticket, resolved_credentials};
use crate::ledger::Reconciliation;
use crate::operator::{self, Signing};
use crate::service::server::Peer;
use crate::service::wire::{ExecBeginBody, ExecEndBody, Refusal, ReviewsBody, Role};

const B64: base64::engine::GeneralPurpose = base64::engine::general_purpose::STANDARD;

/// A ticket the executor claimed and has not reported on.
pub(super) struct Claimed {
    uid: u32,
    ticket: Ticket,
    /// The executor's environment: its named secrets are redacted from the output.
    env: HashMap<String, String>,
    at: u64,
}

fn body<T: serde::de::DeserializeOwned>(value: &Value) -> Result<T, Refusal> {
    serde_json::from_value(value.clone()).map_err(|e| Refusal::new("malformed", e.to_string()))
}

fn refused(r: &operator::Refused) -> Refusal {
    match r {
        operator::Refused::AlreadyUsed => Refusal::new("already_used", r.to_string()),
        operator::Refused::Invalid(m) => Refusal::new("invalid", m.clone()),
        operator::Refused::State(m) => Refusal::new("state_unwritable", m.clone()),
    }
}

impl Service {
    /// Who must sign what `uid` records: a user who also runs agents must, outside
    /// `individual`, sign with a listed approver key.
    fn signing(&self, uid: u32) -> Signing {
        let individual = self.read().policy.profile.is_individual();
        if !individual && self.roles(uid).contains(&Role::Agent) {
            Signing::Required
        } else {
            Signing::AsListed
        }
    }

    fn store(&self) -> crate::store::Store {
        let loaded = self.read();
        crate::store::Store::new(self.dir.clone()).requiring_signed(loaded.policy.approvals.require_signed)
    }

    /// Claims `ticket` for the executor in `peer`'s process: decided again under
    /// the policy now in force and recorded before anything runs. Returns the
    /// ticket, the executor settings and the scoped credentials it qualifies for.
    pub(super) fn exec_begin(&self, peer: Peer, value: &Value, now: u64) -> Result<Value, Refusal> {
        let b: ExecBeginBody = body(value)?;
        // Whose ticket it is, before anything is used up: a ticket is not a bearer
        // capability, and another user's claim must neither run it nor consume it.
        let path = self
            .dir
            .join("tickets")
            .join(format!("{}.json", crate::store::safe(&b.ticket)));
        if let Ok(Some(peek)) = crate::store::read_json::<Ticket>(&path) {
            self.bind_session(&peek.session_id, peer.uid, now)?;
        }
        // The command is resolved again as the executor's environment sees it, as
        // when the executor decided in its own process.
        let endpoint = self.endpoint(b.env.clone());
        let ticket = match endpoint.claim(&b.ticket, now) {
            Ok(ticket) => ticket,
            Err(executed) => {
                let reason = match executed.outcome {
                    crate::executor::Outcome::Refused { reason } => reason,
                    other => format!("{other:?}"),
                };
                return Err(Refusal::new("ticket_refused", reason));
            }
        };
        self.bind_session(&ticket.session_id, peer.uid, now)?;
        let config = &endpoint.policy.executor;
        let credentials = resolved_credentials(config, &ticket);
        // Where credentials come from stays with the service.
        let executor = ExecutorConfig {
            credentials: Vec::new(),
            ..config.clone()
        };
        let answer = json!({"ticket": ticket, "executor": executor, "credentials": credentials});
        lock(&self.claimed).insert(
            ticket.id.clone(),
            Claimed {
                uid: peer.uid,
                ticket,
                env: b.env,
                at: now,
            },
        );
        Ok(answer)
    }

    /// Records the outcome of a ticket this caller claimed, and returns the output
    /// with secrets redacted.
    pub(super) fn exec_end(&self, peer: Peer, value: &Value, now: u64) -> Result<Value, Refusal> {
        let b: ExecEndBody = body(value)?;
        let claimed = {
            let mut claimed = lock(&self.claimed);
            match claimed.get(&b.ticket) {
                Some(c) if c.uid == peer.uid => claimed.remove(&b.ticket),
                _ => None,
            }
        };
        let Some(claimed) = claimed else {
            return Err(Refusal::new(
                "unknown_ticket",
                "no ticket by that id is running for this user; its claim is held when its deadline passes",
            ));
        };
        let decode = |text: &str| {
            B64.decode(text)
                .map_err(|e| Refusal::new("malformed", format!("output: {e}")))
        };
        let (stdout, stderr) = (decode(&b.stdout)?, decode(&b.stderr)?);
        let executed = self
            .endpoint(claimed.env)
            .settle(&claimed.ticket, b.outcome, stdout, stderr, now);
        Ok(
            json!({"outcome": executed.outcome, "stdout": B64.encode(&executed.stdout),
            "stderr": B64.encode(&executed.stderr), "redacted": executed.redacted, "hold": executed.hold}),
        )
    }

    /// Whether `op`'s lease is held: by this service for a ticket an executor
    /// claimed through it and has not reported on, or else by a live executor
    /// process. A claim leased to this service that no executor holds (the service
    /// restarted, or the executor stopped reporting) can no longer be settled.
    pub(super) fn lease_held(&self, op: &crate::ledger::Operation) -> bool {
        if op.lease == Some(std::process::id()) {
            return lock(&self.claimed)
                .values()
                .any(|c| c.ticket.session_id == op.session_id && c.ticket.action_digest == op.action_digest);
        }
        crate::health::lease_held(op)
    }

    /// Forgets claims whose executor never reported past the executor's timeout:
    /// their ledger claims remain, and the sweep holds them.
    pub(super) fn forget_claims(&self, now: u64) {
        let limit = self.read().policy.executor.timeout_secs.saturating_add(120);
        lock(&self.claimed).retain(|_, c| now.saturating_sub(c.at) <= limit);
    }

    pub(super) fn reviews(&self, value: &Value) -> Result<Value, Refusal> {
        let b: ReviewsBody = body(value)?;
        Ok(json!({"reviews": self.store().reviews(&b.digest)}))
    }

    pub(super) fn approve(&self, peer: Peer, value: &Value) -> Result<Value, Refusal> {
        let approval: Approval = body(value)?;
        operator::approve(&self.store(), &approval, self.signing(peer.uid)).map_err(|r| refused(&r))?;
        Ok(json!({"approval": approval, "id": approval.id()}))
    }

    pub(super) fn authorize(&self, peer: Peer, value: &Value) -> Result<Value, Refusal> {
        let auth: TaskAuthorization = body(value)?;
        operator::authorize(&self.store(), &auth, self.signing(peer.uid)).map_err(|r| refused(&r))?;
        Ok(json!({"authorization": auth}))
    }

    pub(super) fn reconcile(&self, peer: Peer, value: &Value, now: u64) -> Result<Value, Refusal> {
        let rec: Reconciliation = body(value)?;
        let held = operator::reconcile(&self.store(), &rec, self.signing(peer.uid), now).map_err(|r| refused(&r))?;
        Ok(json!({"reconciled": held.id, "outcome": rec.outcome, "signed": rec.kid.is_some()}))
    }
}
