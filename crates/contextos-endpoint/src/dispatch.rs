//! `ctx endpoint exec --ticket <id>`: governed dispatch of a decided command.

use serde_json::{Value, json};

use crate::approval::Approval;
use crate::engine::{Capabilities, Endpoint};
use crate::executor::{Outcome, Ticket, run};
use crate::grant::{Binding, ExecutionGrant};
use crate::ledger::{Via, operation_id};
use crate::obligation::obligations;
use crate::observation::ActionObservation;
use crate::observe::{ToolCall, observe};
use crate::policy::Verdict;
use crate::store::{read_json, safe};

/// What the executor did with a ticket.
#[derive(Debug, Clone)]
pub struct Executed {
    pub outcome: Outcome,
    pub stdout: Vec<u8>,
    pub stderr: Vec<u8>,
    /// Secrets redacted from the output.
    pub redacted: usize,
    pub hold: Option<String>,
}

impl Executed {
    #[must_use]
    pub fn refused(reason: impl Into<String>) -> Self {
        Self {
            outcome: Outcome::Refused { reason: reason.into() },
            stdout: Vec::new(),
            stderr: Vec::new(),
            redacted: 0,
            hold: None,
        }
    }

    /// Tells the caller something the record is missing, on standard error.
    fn note(&mut self, text: &str) {
        self.stderr
            .extend_from_slice(format!("\ncontextos: {text}\n").as_bytes());
    }

    /// The process exit code that reports this outcome.
    #[must_use]
    pub fn exit_code(&self) -> i32 {
        match &self.outcome {
            Outcome::Completed { code } | Outcome::Failed { code } => *code,
            Outcome::Unknown { .. } => 124,
            Outcome::Refused { .. } => 126,
        }
    }
}

impl Endpoint {
    /// Consumes a ticket and runs its command if it is still authorized: the policy
    /// that decided it is the one in force, nothing it resolves has changed, and the
    /// decision taken again now (session labels, holds, task authorization, the
    /// policy's source) allows it. A ticket issued for an action that needed review
    /// runs only with a ContextOS approval of that action: invoking the executor is
    /// not consent.
    pub fn execute(&self, ticket_id: &str, now: u64) -> Executed {
        let ticket = match self.claim(ticket_id, now) {
            Ok(ticket) => ticket,
            Err(refused) => return refused,
        };
        let (outcome, stdout, stderr) = run(&self.policy.executor, &ticket);
        self.settle(&ticket, outcome, stdout, stderr, now)
    }

    /// Records what a claimed ticket's command did, with secrets redacted from its
    /// output: the second half of [`Endpoint::execute`], which the endpoint service
    /// runs when the command ran in the executor's own process.
    #[must_use]
    pub fn settle(&self, ticket: &Ticket, outcome: Outcome, stdout: Vec<u8>, stderr: Vec<u8>, now: u64) -> Executed {
        let (out, n1) = self.detectors().redact(&String::from_utf8_lossy(&stdout));
        let (err, n2) = self.detectors().redact(&String::from_utf8_lossy(&stderr));
        let executed = Executed {
            outcome,
            stdout: if n1 > 0 { out.into_bytes() } else { stdout },
            stderr: if n2 > 0 { err.into_bytes() } else { stderr },
            redacted: n1 + n2,
            hold: None,
        };
        self.finish(ticket, executed, now)
    }

    /// Consumes a ticket and authorizes it: everything before the command starts.
    /// After this an executor that dies leaves the action pending, and a pending
    /// action nobody reports on becomes a hold.
    pub fn claim(&self, ticket_id: &str, now: u64) -> Result<Ticket, Executed> {
        let path = self.store.dir.join("tickets").join(format!("{}.json", safe(ticket_id)));
        let consumed = path.with_extension("used");
        // Renaming is the single use: a second run finds no ticket.
        if std::fs::rename(&path, &consumed).is_err() {
            return Err(Executed::refused(format!(
                "ticket {ticket_id} does not exist or was already used"
            )));
        }
        let ticket: Ticket = match read_json(&consumed) {
            Ok(Some(t)) => t,
            _ => return Err(Executed::refused("ticket unreadable")),
        };
        let _ = std::fs::remove_file(&consumed);
        let refused = |reason: String| Err(self.finish(&ticket, Executed::refused(reason), now));
        if now > ticket.expires_at {
            return refused("ticket expired; propose the command again".into());
        }
        let call = ToolCall {
            session_id: ticket.session_id.clone(),
            tool_call_id: ticket.tool_call_id.clone(),
            agent: "executor".into(),
            agent_version: None,
            tool: "Bash".into(),
            input: json!({"command": ticket.command}),
            cwd: ticket.cwd.clone(),
        };
        let obs = observe(&call, &self.policy, &self.machine, self.detectors());
        if obs.provenance.policy_digest.as_deref() != Some(ticket.policy_digest.as_str()) {
            return refused("the policy changed since the command was decided; propose it again".into());
        }
        if obs.resolution_digest() != ticket.resolution_digest {
            return refused("what the command acts on changed since it was decided (a path, context, profile or remote); propose it again".into());
        }
        match self.authorize(&ticket, &obs, now) {
            Ok((None, attempt)) => Ok(Ticket { attempt, ..ticket }),
            Ok((Some(reason), _)) => refused(reason),
            // Nothing runs that the journal and the pending list do not show.
            Err(e) => refused(format!("could not record the dispatch: {e}")),
        }
    }

    /// Decides the ticket's action again, under the session's lock, and records the
    /// dispatch before anything runs: `Some(reason)` refuses it.
    ///
    /// The approval that counts is the ticket's execution grant, verified again now
    /// (never past the approval's expiry, not revoked, still signed by a listed
    /// approver, for this session, action, resolution and policy), or an approval
    /// granted since. Either satisfies only the obligations it covers: an
    /// obligation that arose after the review (a hold, a label, a flag) refuses
    /// the ticket. An allowed consequential command is claimed in the endpoint-wide
    /// ledger before it runs, so an executor that dies leaves a claim that any
    /// session's next decision turns into a hold.
    ///
    /// The grant's redemption and the ledger claim are separate writes, ordered so
    /// that every interruption fails safe: the claim first (a crash after it leaves
    /// a claim that becomes a hold, and nothing ran), then the redemption (if it
    /// fails, the claim is withdrawn and nothing runs).
    /// Returns the refusal, if any, and the ledger attempt the dispatch holds.
    fn authorize(
        &self,
        ticket: &Ticket,
        obs: &ActionObservation,
        now: u64,
    ) -> Result<(Option<String>, Option<String>), String> {
        let authorization = self.store.authorization_for(obs.context.repository.as_deref(), now);
        let op_id = operation_id(&ticket.session_id, ticket.tool_call_id.as_deref().unwrap_or(&ticket.id));
        // In-flight claims before holds (see `pre_tool`); unreadable state refuses.
        let in_flight = self.store.in_flight(&op_id, &ticket.session_id)?;
        let unknown: Vec<String> = self
            .store
            .holds_checked()?
            .into_iter()
            .flat_map(|h| h.targets)
            .collect();
        let caps = Capabilities {
            // The executor redacts what it returns itself.
            redact_output: true,
            rewrite_input: false,
        };
        let store = &self.store;
        store.with_session(&ticket.session_id, now, |state, journal| {
            let mut view = self.session_view(state, authorization.clone(), unknown, in_flight, caps);
            let (carried, grant_error) = match &ticket.grant {
                Some(g) => match g.verify(ticket, store, now) {
                    Ok(()) => (Some(g.clone()), None),
                    Err(e) => (None, Some(e)),
                },
                None => (None, None),
            };
            let fresh = if carried.is_none() && grant_error.is_none() {
                store.approval_for(&ticket.action_digest, Some(&ticket.session_id), now)
            } else {
                None
            };
            view.approval = carried.as_ref().map(ExecutionGrant::scope).or_else(|| fresh.as_ref().map(Approval::scope));
            let mut decision = self.judge(obs, &view, now);
            // An approval present for a ticket under review counts even when the
            // obligations it was asked for are gone by now.
            let approved = decision.reasons.iter().any(|r| r.code == "approved")
                || ((ticket.review || carried.is_some()) && view.approval.is_some() && decision.verdict == Verdict::Allow);
            // The proposal's own review (an evaluator's flag included) stands until a
            // person's approval covers it.
            if ticket.review && !approved {
                decision.add(
                    "approval_required",
                    Verdict::Ask,
                    format!("approve it with `ctx endpoint approve {}`, then run it again", ticket.action_digest),
                );
            }
            let mut refusal = grant_error.clone().or_else(|| {
                (decision.verdict != Verdict::Allow)
                    .then(|| format!("{} at dispatch: {}", verdict_name(decision.verdict), decision.summary()))
            });
            let mut op = crate::issue::operation(obs, &ticket.session_id, ticket.tool_call_id.as_deref().unwrap_or(&ticket.id), Via::Executor, now + self.policy.executor.timeout_secs + 60, now);
            // The logical action is the one the hook decided and may have claimed.
            op.action_digest.clone_from(&ticket.action_digest);
            let mut claim = None;
            if refusal.is_none() && !op.targets.is_empty() {
                match store.claim_operation(&op, self.policy.rules.unknown_outcome == Verdict::Allow)? {
                    Ok(own) => claim = Some(own),
                    Err(conflict) => {
                        let (code, detail) = conflict.reason();
                        refusal = Some(format!("denied at dispatch: {code}: {detail}"));
                    }
                }
            }
            let mut redeemed = None;
            if refusal.is_none() && approved {
                let grant = carried.clone().or_else(|| {
                    fresh.clone().filter(|a| store.consume(a)).map(|a| {
                        let binding = Binding {
                            requested_by: "executor",
                            session_id: &ticket.session_id,
                            tool_call_id: ticket.tool_call_id.as_deref(),
                            action_digest: &ticket.action_digest,
                            resolution_digest: &ticket.resolution_digest,
                            policy_digest: &ticket.policy_digest,
                            authorization: authorization.as_ref().map(|a| a.id.as_str()),
                        };
                        ExecutionGrant::issue(a, &binding, obligations(&decision), now)
                    })
                });
                match grant {
                    Some(g) if store.redeem_grant(&g.id) => redeemed = Some(g.id),
                    Some(g) => refusal = Some(format!("the execution grant {} was already redeemed", g.id)),
                    None => refusal = Some("the approval of this action was already used".into()),
                }
            }
            // Revocation is checked once more after redemption, the last step before
            // the command starts: a revocation recorded from here on does not stop it.
            if refusal.is_none() && redeemed.is_some() {
                let used = carried.as_ref().map(|g| &g.approval).or(fresh.as_ref());
                if used.is_some_and(|a| store.approval_revoked(a)) {
                    refusal = Some("the approval was revoked during dispatch".into());
                }
            }
            if let Some(own) = &claim {
                if refusal.is_some() {
                    // Confirmed not dispatched: the tool call ends here.
                    let _ = store.settle_operation(&own.id, &own.attempt, "refused", now);
                } else if let Some(id) = &redeemed
                    && !store.name_grant(&own.id, &own.attempt, id)?
                {
                    refusal = Some("the operation's claim was taken over".into());
                }
            }
            journal.record(json!({
                "kind": "dispatch",
                "ticket": ticket.id,
                "tool_call_id": ticket.tool_call_id,
                "action_digest": ticket.action_digest,
                "operation": claim.as_ref().map(|c| &c.id),
                "attempt": claim.as_ref().map(|c| &c.attempt),
                "generation": claim.as_ref().map(|c| c.generation),
                "verdict": decision.verdict,
                "reasons": decision.reasons.iter().map(|r| json!({"code": r.code, "verdict": r.verdict})).collect::<Vec<_>>(),
                "grant": redeemed,
                "grant_refused": grant_error,
                "approval_used": redeemed.is_some(),
                "refused": refusal,
            }));
            let attempt = claim.filter(|_| refusal.is_none()).map(|c| c.attempt);
            Ok((refusal, attempt))
        })?
    }

    /// Records the outcome. A consequential command that did not complete is held:
    /// killed, timed out or failed, its effects are unknown (an exit code does not
    /// say what a shell command changed before it ended). A hold that cannot be
    /// written leaves the ledger claim, which a later sweep holds.
    pub(crate) fn finish(&self, ticket: &Ticket, mut executed: Executed, now: u64) -> Executed {
        let op_id = operation_id(&ticket.session_id, ticket.tool_call_id.as_deref().unwrap_or(&ticket.id));
        let unknown = match &executed.outcome {
            Outcome::Unknown { reason } => Some(reason.clone()),
            Outcome::Failed { code } => Some(format!(
                "exited {code}; a failing command may still have applied effects"
            )),
            Outcome::Completed { .. } | Outcome::Refused { .. } => None,
        };
        // Only this dispatch's own attempt: a refused ticket holds none, and a stale
        // one never settles the attempt that runs.
        let op = ticket
            .attempt
            .as_ref()
            .and_then(|attempt| self.store.operation(&op_id).filter(|o| &o.attempt == attempt));
        let settled = match (&op, unknown) {
            (Some(op), Some(reason)) if !op.targets.is_empty() => {
                self.store.hold_operation(op, &reason, now).map(|h| {
                    executed.hold = Some(h.id);
                })
            }
            (Some(op), _) => self
                .store
                .settle_operation(&op.id, &op.attempt, "completed", now)
                .map(|_| ()),
            (None, _) => Ok(()),
        };
        if let Err(e) = settled {
            executed.note(&format!(
                "the outcome could not be settled in the ledger ({e}); the operation stays claimed and is held when its deadline passes"
            ));
        }
        let outcome = serde_json::to_value(&executed.outcome).unwrap_or(Value::Null);
        let recorded = self.store.with_session(&ticket.session_id, now, |_, journal| {
            journal.record(json!({
                "kind": "executed",
                "ticket": ticket.id,
                "tool_call_id": ticket.tool_call_id,
                "action_digest": ticket.action_digest,
                "operation": op.as_ref().map(|o| o.id.clone()),
                "outcome": outcome,
                "stdout_digest": contextos_contract::canonical::sha256_text(&String::from_utf8_lossy(&executed.stdout)),
                "stderr_digest": contextos_contract::canonical::sha256_text(&String::from_utf8_lossy(&executed.stderr)),
                "redacted": executed.redacted,
                "hold": executed.hold,
                "confinement": self.policy.executor.effective_confinement(),
            }));
        });
        if let Err(e) = recorded {
            executed.note(&format!(
                "the outcome could not be recorded in the session journal: {e}"
            ));
        }
        executed
    }
}

fn verdict_name(verdict: Verdict) -> &'static str {
    match verdict {
        Verdict::Allow => "allowed",
        Verdict::Ask => "needs approval",
        Verdict::Deny => "denied",
    }
}
