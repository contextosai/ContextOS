//! What authorizes an action at a given moment: the session as the decision sees it,
//! and the policy's decision with what the policy's own source implies (invalid,
//! suspended, expired). The hook and the executor's dispatch both decide through
//! these, so a ticket is judged at dispatch by the rules that issued it.

use crate::decide::{Decision, SessionView, TaskAuthorization, decide};
use crate::engine::{Capabilities, Endpoint};
use crate::observation::ActionObservation;
use crate::store::SessionState;

impl Endpoint {
    /// The session view a decision sees: its labels, the task authorization, targets
    /// whose outcome is unknown and exclusive targets other operations are claiming.
    /// The caller sets the approval that counts, if any.
    #[must_use]
    pub fn session_view(
        &self,
        state: &SessionState,
        authorization: Option<TaskAuthorization>,
        unknown_outcomes: Vec<String>,
        in_flight: Vec<String>,
        caps: Capabilities,
    ) -> SessionView {
        SessionView {
            secrets: state.labels.secrets.is_some(),
            untrusted: state.labels.untrusted.is_some(),
            authorization,
            unknown_outcomes,
            in_flight,
            mcp: None,
            approval: None,
            can_redact_output: caps.redact_output,
            can_rewrite_input: caps.rewrite_input,
        }
    }

    /// Whether `command` is one call of the executor (`ctx endpoint exec …`).
    #[must_use]
    pub fn runs_executor(&self, command: &str) -> bool {
        let script = crate::shell::parse(command);
        let commands = script.all_commands();
        let [only] = commands.as_slice() else {
            return false;
        };
        let words: Vec<&str> = only.argv.iter().map(|w| w.text.as_str()).collect();
        let executor: Vec<&str> = self.executor_command.split_whitespace().collect();
        let named = only
            .program()
            .is_some_and(|p| self.machine.admin_programs.iter().any(|a| a == p));
        let rest = words.get(1..3) == Some(["endpoint", "exec"].as_slice());
        (named && rest) || words.starts_with(&executor)
    }

    /// The policy's decision on `obs` with the policy source applied.
    #[must_use]
    pub fn judge(&self, obs: &ActionObservation, view: &SessionView, now: u64) -> Decision {
        let mut decision = decide(obs, &self.policy, view, now);
        if decision.reasons.iter().any(|r| r.code == "secret_egress") {
            let call = obs.identity.tool_call_id.as_deref();
            let copies = crate::copies::copies(&self.machine.state_dir, &obs.identity.session_id, call);
            crate::copies::explain(&mut decision, &copies);
        }
        self.apply_source(obs, &mut decision, now);
        self.policy.agents.check(&obs.identity.agent, &mut decision);
        decision
    }
}
