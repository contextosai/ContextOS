//! `ctx endpoint exec --ticket <id>`: governed dispatch of a decided command.

use serde_json::{Value, json};

use crate::engine::{Endpoint, fresh_id};
use crate::executor::{Outcome, Ticket, run};
use crate::observe::{ToolCall, observe};
use crate::policy::Verdict;
use crate::store::{Hold, read_json, safe};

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
    fn refused(reason: impl Into<String>) -> Self {
        Self {
            outcome: Outcome::Refused { reason: reason.into() },
            stdout: Vec::new(),
            stderr: Vec::new(),
            redacted: 0,
            hold: None,
        }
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
    /// Consumes a ticket and runs its command if nothing it resolves has changed.
    pub fn execute(&self, ticket_id: &str, now: u64) -> Executed {
        let path = self.store.dir.join("tickets").join(format!("{}.json", safe(ticket_id)));
        let consumed = path.with_extension("used");
        // Renaming is the single use: a second run finds no ticket.
        if std::fs::rename(&path, &consumed).is_err() {
            return Executed::refused(format!("ticket {ticket_id} does not exist or was already used"));
        }
        let ticket: Ticket = match read_json(&consumed) {
            Ok(Some(t)) => t,
            _ => return Executed::refused("ticket unreadable"),
        };
        let _ = std::fs::remove_file(&consumed);
        if now > ticket.expires_at {
            return self.finish(
                &ticket,
                Executed::refused("ticket expired; propose the command again"),
                now,
            );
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
        if obs.resolution_digest() != ticket.resolution_digest {
            return self.finish(
                &ticket,
                Executed::refused("what the command acts on changed since it was decided (a path, context, profile or remote); propose it again"),
                now,
            );
        }
        let view = crate::decide::SessionView {
            authorization: self.store.authorization_for(obs.context.repository.as_deref(), now),
            // The executor redacts what it returns itself.
            can_redact_output: true,
            ..crate::decide::SessionView::default()
        };
        let decision = crate::decide::decide(&obs, &self.policy, &view, now);
        if decision.verdict == Verdict::Deny {
            return self.finish(
                &ticket,
                Executed::refused(format!("denied at dispatch: {}", decision.summary())),
                now,
            );
        }
        let (outcome, stdout, stderr) = run(&self.policy.executor, &ticket);
        let (out, n1) = self.detectors().redact(&String::from_utf8_lossy(&stdout));
        let (err, n2) = self.detectors().redact(&String::from_utf8_lossy(&stderr));
        let executed = Executed {
            outcome,
            stdout: if n1 > 0 { out.into_bytes() } else { stdout },
            stderr: if n2 > 0 { err.into_bytes() } else { stderr },
            redacted: n1 + n2,
            hold: None,
        };
        self.finish(&ticket, executed, now)
    }

    /// Records the outcome; a consequential command with an unknown outcome is held.
    fn finish(&self, ticket: &Ticket, mut executed: Executed, now: u64) -> Executed {
        if matches!(executed.outcome, Outcome::Unknown { .. }) && !ticket.targets.is_empty() {
            let hold = Hold {
                id: fresh_id("hold"),
                session_id: ticket.session_id.clone(),
                action_digest: ticket.action_digest.clone(),
                targets: ticket.targets.clone(),
                reason: match &executed.outcome {
                    Outcome::Unknown { reason } => reason.clone(),
                    _ => String::new(),
                },
                at: now,
            };
            if self.store.hold(&hold).is_ok() {
                executed.hold = Some(hold.id);
            }
        }
        let outcome = serde_json::to_value(&executed.outcome).unwrap_or(Value::Null);
        let _ = self.store.with_session(&ticket.session_id, now, |state, journal| {
            if let Some(id) = &ticket.tool_call_id {
                state.pending.retain(|p| &p.tool_call_id != id);
            }
            journal.record(json!({
                "kind": "executed",
                "ticket": ticket.id,
                "tool_call_id": ticket.tool_call_id,
                "action_digest": ticket.action_digest,
                "outcome": outcome,
                "stdout_digest": contextos_contract::canonical::sha256_text(&String::from_utf8_lossy(&executed.stdout)),
                "stderr_digest": contextos_contract::canonical::sha256_text(&String::from_utf8_lossy(&executed.stderr)),
                "redacted": executed.redacted,
                "hold": executed.hold,
                "confinement": self.policy.executor.confinement,
            }));
        });
        executed
    }
}
