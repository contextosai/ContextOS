//! `[agents]`: which coding agents may act on this machine.
//!
//! An organization that has approved some agents and not others lists them:
//! `allowed` (only these) or `blocked` (all but these). Every call from an agent the
//! policy does not allow is denied with `agent_not_allowed`, reads included: the
//! agent is not to work here at all. The agent is the one whose hook asked, so this
//! governs the agents ContextOS integrates with; an agent with no hook installed is
//! not stopped by it, and the inventory and coverage reports show it.

use serde::{Deserialize, Serialize};

use crate::decide::Decision;
use crate::policy::Verdict;

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(deny_unknown_fields)]
pub struct AgentsPolicy {
    /// Only these agents may act; empty allows any not blocked.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub allowed: Vec<String>,
    /// These agents may not act.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub blocked: Vec<String>,
}

impl AgentsPolicy {
    #[must_use]
    pub fn is_default(&self) -> bool {
        self == &Self::default()
    }

    pub fn validate(&self) -> Result<(), String> {
        if let Some(a) = self
            .allowed
            .iter()
            .chain(&self.blocked)
            .find(|a| !crate::hook::AGENTS.contains(&a.as_str()))
        {
            return Err(format!(
                "agents: unknown agent {a:?}; one of {}",
                crate::hook::AGENTS.join(", ")
            ));
        }
        if !self.allowed.is_empty() && !self.blocked.is_empty() {
            return Err("agents: list allowed or blocked, not both".into());
        }
        Ok(())
    }

    /// Whether `agent` may act here.
    #[must_use]
    pub fn permits(&self, agent: &str) -> bool {
        !self.blocked.iter().any(|a| a == agent) && (self.allowed.is_empty() || self.allowed.iter().any(|a| a == agent))
    }

    /// Denies the call when its agent is not allowed.
    pub fn check(&self, agent: &str, decision: &mut Decision) {
        if !self.permits(agent) {
            decision.add(
                "agent_not_allowed",
                Verdict::Deny,
                format!("the organization's policy does not allow {agent} on this machine"),
            );
        }
    }
}

#[cfg(test)]
mod tests {
    use serde_json::json;

    use super::*;
    use crate::engine::tests::Harness;

    #[test]
    fn lists_name_known_agents_and_one_kind() {
        let p = |t: &str| crate::policy::Policy::parse(t).map(|p| p.agents);
        assert!(p("[agents]\nallowed = [\"claude-code\", \"codex\"]").is_ok());
        assert!(p("[agents]\nblocked = [\"aider\"]").is_err());
        assert!(p("[agents]\nallowed = [\"codex\"]\nblocked = [\"cursor\"]").is_err());
        let blocked = AgentsPolicy {
            blocked: vec!["cursor".into()],
            ..AgentsPolicy::default()
        };
        assert!(blocked.permits("codex") && !blocked.permits("cursor"));
        // The policy digest of a policy without [agents] is unchanged.
        let plain = crate::policy::Policy::parse("id = \"p\"").unwrap();
        assert!(!serde_json::to_string(&plain).unwrap().contains("agents"));
    }

    #[test]
    fn an_agent_the_policy_does_not_allow_is_refused_even_a_read() {
        let h = Harness::new("agents-allowed", "[agents]\nallowed = [\"codex\"]\n");
        let (verdict, out) = h.pre("Read", json!({"file_path": "README.md"}));
        assert_eq!(verdict, "deny", "{out}");
        let reason = out["hookSpecificOutput"]["permissionDecisionReason"]
            .as_str()
            .unwrap_or_default();
        assert!(reason.contains("does not allow claude-code"), "{reason}");
        let h = Harness::new("agents-blocked", "[agents]\nblocked = [\"cursor\"]\n");
        assert_eq!(h.pre("Read", json!({"file_path": "README.md"})).0, "allow");
    }
}
