//! Which agent each escalated run belongs to, kept after the run leaves the fleet's
//! recent-run window.
//!
//! The runtime's escalation listing names the run but not the agent, and Tower keeps
//! only the most recent runs. Without this index an escalation that stays open longer
//! than its run stays in that window could never be attributed, so separation of
//! duties could never be checked and it could never be resolved from Tower. The index
//! is filled from the verified chain: when an `escalation_opened` entry is folded in,
//! the run's agent (from its verified `run_admitted` entry) is recorded here. It is
//! bounded, oldest first out, and saved with the fleet checkpoint.

use std::collections::{HashMap, VecDeque};

use contextos_audit::AuditEntry;
use serde::{Deserialize, Serialize};

use crate::fleet::{AgentKey, Fleet};

/// Escalated runs remembered across the whole fleet.
pub const MAX_ESCALATED_RUNS: usize = 100_000;

/// `(source, run_id)` → agent, for runs that opened an escalation.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct EscalatedRuns {
    agents: HashMap<String, AgentKey>,
    order: VecDeque<String>,
}

fn key(source: &str, run_id: &str) -> String {
    format!("{source}\u{0}{run_id}")
}

impl EscalatedRuns {
    pub fn get(&self, source: &str, run_id: &str) -> Option<&AgentKey> {
        self.agents.get(&key(source, run_id))
    }

    pub fn len(&self) -> usize {
        self.agents.len()
    }

    pub fn is_empty(&self) -> bool {
        self.agents.is_empty()
    }

    fn record(&mut self, source: &str, run_id: &str, agent: AgentKey) {
        let k = key(source, run_id);
        if self.agents.insert(k.clone(), agent).is_none() {
            self.order.push_back(k);
        }
        while self.order.len() > MAX_ESCALATED_RUNS {
            if let Some(old) = self.order.pop_front() {
                self.agents.remove(&old);
            }
        }
    }
}

/// Records the agent of `entry`'s run when the entry (already folded into `fleet`)
/// opened an escalation.
pub fn note(fleet: &mut Fleet, source: &str, entry: &AuditEntry) {
    if entry.kind != "escalation_opened" {
        return;
    }
    let Some(run_id) = entry.payload["run_id"].as_str() else {
        return;
    };
    if let Some(agent) = fleet.run(source, run_id).map(|r| r.agent.clone()) {
        fleet.escalated.record(source, run_id, agent);
    }
}

/// The agent an escalation's run belongs to: from the recent-run window, else from
/// the escalated-run index. `None` when neither holds it.
pub fn agent_of(fleet: &Fleet, source: &str, run_id: &str) -> Option<AgentKey> {
    fleet
        .run(source, run_id)
        .map(|r| r.agent.clone())
        .or_else(|| fleet.escalated.get(source, run_id).cloned())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_index_is_bounded_oldest_first() {
        let mut index = EscalatedRuns::default();
        for i in 0..=MAX_ESCALATED_RUNS {
            index.record("s", &format!("r{i}"), "t/a".into());
        }
        assert_eq!(index.len(), MAX_ESCALATED_RUNS);
        assert!(index.get("s", "r0").is_none());
        assert_eq!(
            index.get("s", &format!("r{MAX_ESCALATED_RUNS}")).map(String::as_str),
            Some("t/a")
        );
        index.record("s", "r1", "t/b".into());
        assert_eq!(index.len(), MAX_ESCALATED_RUNS, "re-recording does not grow it");
    }

    #[test]
    fn an_escalated_run_stays_attributed_after_it_leaves_the_window() {
        use crate::fleet::tests::entry;
        use serde_json::json;
        let mut fleet = Fleet::new(1, 24);
        let admit = |seq, run: &str| entry(seq, "run_admitted", json!({"run_id": run, "agent_id": "agt_support"}));
        fleet.apply("eu", &admit(1, "r1"));
        fleet.apply(
            "eu",
            &entry(
                2,
                "escalation_opened",
                json!({"run_id": "r1", "escalation_id": "esc_1"}),
            ),
        );
        fleet.apply("eu", &admit(3, "r2"));
        assert!(fleet.run("eu", "r1").is_none(), "evicted from the recent-run window");
        assert_eq!(agent_of(&fleet, "eu", "r1").as_deref(), Some("acme/agt_support"));
        assert_eq!(agent_of(&fleet, "eu", "r2").as_deref(), Some("acme/agt_support"));
        assert_eq!(agent_of(&fleet, "eu", "unknown"), None);
        assert_eq!(agent_of(&fleet, "us", "r1"), None, "per source");
    }
}
