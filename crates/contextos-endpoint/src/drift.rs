//! Agent hooks that disappear between fleet reports, and their repair.
//!
//! Each report remembers every integration's status (`integrations.json`). An agent
//! that was hooked at the last report and has no hook now has drifted: a settings
//! file was edited, reset or replaced. With `[fleet] repair_hooks = true` the
//! endpoint reinstalls that agent's user-scope hooks before it reports, and the
//! report names each repair (agent, status before, status after), so Tower records
//! the drift and whether it was repaired even when it never saw the gap. Managed
//! hooks are an administrator's: they are reported, never rewritten here.

use std::collections::BTreeMap;
use std::path::Path;

use serde::{Deserialize, Serialize};

use crate::coverage::Status;
use crate::fleet::IntegrationReport;

const FILE: &str = "integrations.json";

/// Agents whose user-scope hooks `ctx endpoint install` writes.
pub const REPAIRABLE: [&str; 3] = ["claude-code", "codex", "cursor"];

/// The policy's `[fleet]` table.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(deny_unknown_fields)]
pub struct FleetConfig {
    /// Reinstall user-scope hooks that disappeared since the last report.
    #[serde(default)]
    pub repair_hooks: bool,
}

impl FleetConfig {
    #[must_use]
    pub fn is_default(&self) -> bool {
        *self == Self::default()
    }
}

/// One repair attempt, as the report carries it.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RepairReport {
    pub agent: String,
    /// The status at the previous report.
    pub from: Status,
    /// The status after reinstalling: still `not_installed` when the repair failed.
    pub to: Status,
}

impl RepairReport {
    #[must_use]
    pub fn succeeded(&self) -> bool {
        hooked(self.to)
    }
}

/// Whether a status means the agent's tool calls reach ContextOS.
#[must_use]
pub fn hooked(s: Status) -> bool {
    !matches!(s, Status::NotInstalled | Status::Unsupported)
}

/// The statuses recorded at the last report; empty when there is none.
#[must_use]
pub fn load(dir: &Path) -> BTreeMap<String, Status> {
    std::fs::read(dir.join(FILE))
        .ok()
        .and_then(|b| serde_json::from_slice(&b).ok())
        .unwrap_or_default()
}

/// Records the statuses of this report for the next one.
///
/// # Errors
/// When the state directory cannot be written.
pub fn save(dir: &Path, now: &[IntegrationReport]) -> Result<(), String> {
    let map: BTreeMap<&str, Status> = now.iter().map(|i| (i.agent.as_str(), i.status)).collect();
    crate::store::write_json(&dir.join(FILE), &map)
}

/// Agents hooked at the last report that have no hook now and that this endpoint
/// can reinstall.
#[must_use]
pub fn lost(previous: &BTreeMap<String, Status>, now: &[IntegrationReport]) -> Vec<String> {
    now.iter()
        .filter(|i| i.status == Status::NotInstalled && REPAIRABLE.contains(&i.agent.as_str()))
        .filter(|i| previous.get(&i.agent).is_some_and(|s| hooked(*s)))
        .map(|i| i.agent.clone())
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn r(agent: &str, status: Status) -> IntegrationReport {
        IntegrationReport {
            agent: agent.into(),
            status,
        }
    }

    #[test]
    fn only_hooks_that_were_there_and_are_gone_count_as_lost() {
        let dir = std::env::temp_dir().join(format!("contextos-drift-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        assert_eq!(load(&dir).len(), 0);
        save(
            &dir,
            &[
                r("claude-code", Status::PartiallyProtected),
                r("codex", Status::NotInstalled),
                r("cursor", Status::Degraded),
                r("aider", Status::Unsupported),
            ],
        )
        .unwrap();
        let previous = load(&dir);
        let _ = std::fs::remove_dir_all(&dir);
        let now = [
            r("claude-code", Status::NotInstalled),
            r("codex", Status::NotInstalled),
            r("cursor", Status::NotInstalled),
            r("aider", Status::NotInstalled),
        ];
        // Never installed (codex) and not ours to install (aider) are not drift.
        assert_eq!(lost(&previous, &now), vec!["claude-code", "cursor"]);
        assert!(
            !RepairReport {
                agent: "x".into(),
                from: Status::Protected,
                to: Status::NotInstalled
            }
            .succeeded()
        );
    }
}
