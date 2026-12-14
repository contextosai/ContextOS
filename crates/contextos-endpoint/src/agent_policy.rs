//! `[agents]`: which coding agents may act on this machine.
//!
//! An organization that has approved some agents and not others lists them:
//! `allowed` (only these) or `blocked` (all but these). Every call from an agent the
//! policy does not allow is denied with `agent_not_allowed`, reads included: the
//! agent is not to work here at all. The agent is the one whose hook asked, so this
//! governs the agents ContextOS integrates with; an agent with no hook installed is
//! not stopped by it, and the inventory and coverage reports show it.
//!
//! `[agents.platforms.<os>]` (`macos`, `linux`, `windows`) gives one platform its
//! own `allowed` or `blocked` list, which replaces the general lists there:
//!
//! ```toml
//! [agents]
//! allowed = ["claude-code", "codex"]
//! [agents.platforms.linux]
//! allowed = ["claude-code", "codex", "cursor"]
//! ```

use std::collections::BTreeMap;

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
    /// A platform's own lists, in place of the ones above.
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub platforms: BTreeMap<String, PlatformAgents>,
}

/// One platform's `allowed` or `blocked` agents.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(deny_unknown_fields)]
pub struct PlatformAgents {
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub allowed: Vec<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub blocked: Vec<String>,
}

/// The platforms a list may name, as Rust names the operating system.
const PLATFORMS: [&str; 3] = ["macos", "linux", "windows"];

fn check_lists(allowed: &[String], blocked: &[String], what: &str) -> Result<(), String> {
    if let Some(a) = allowed
        .iter()
        .chain(blocked)
        .find(|a| !crate::hook::AGENTS.contains(&a.as_str()))
    {
        return Err(format!(
            "{what}: unknown agent {a:?}; one of {}",
            crate::hook::AGENTS.join(", ")
        ));
    }
    if !allowed.is_empty() && !blocked.is_empty() {
        return Err(format!("{what}: list allowed or blocked, not both"));
    }
    Ok(())
}

impl AgentsPolicy {
    #[must_use]
    pub fn is_default(&self) -> bool {
        self == &Self::default()
    }

    pub fn validate(&self) -> Result<(), String> {
        check_lists(&self.allowed, &self.blocked, "agents")?;
        for (os, lists) in &self.platforms {
            if !PLATFORMS.contains(&os.as_str()) {
                return Err(format!(
                    "agents.platforms: unknown platform {os:?}; one of {}",
                    PLATFORMS.join(", ")
                ));
            }
            check_lists(&lists.allowed, &lists.blocked, &format!("agents.platforms.{os}"))?;
        }
        Ok(())
    }

    /// Whether `agent` may act here.
    #[must_use]
    pub fn permits(&self, agent: &str) -> bool {
        self.permits_on(agent, std::env::consts::OS)
    }

    /// Whether `agent` may act on the platform `os`.
    #[must_use]
    pub fn permits_on(&self, agent: &str, os: &str) -> bool {
        let (allowed, blocked) = self
            .platforms
            .get(os)
            .map_or((&self.allowed, &self.blocked), |p| (&p.allowed, &p.blocked));
        !blocked.iter().any(|a| a == agent) && (allowed.is_empty() || allowed.iter().any(|a| a == agent))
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

    #[test]
    fn a_platform_has_its_own_list() {
        let p = crate::policy::Policy::parse(
            "[agents]\nallowed = [\"claude-code\"]\n[agents.platforms.linux]\nblocked = [\"cursor\"]\n",
        )
        .unwrap()
        .agents;
        assert!(p.permits_on("claude-code", "macos") && !p.permits_on("codex", "macos"));
        assert!(p.permits_on("codex", "linux") && !p.permits_on("cursor", "linux"));
        assert!(crate::policy::Policy::parse("[agents.platforms.beos]\nallowed = [\"codex\"]").is_err());
        assert!(
            crate::policy::Policy::parse("[agents.platforms.linux]\nallowed = [\"codex\"]\nblocked = [\"cursor\"]")
                .is_err()
        );
    }
}
