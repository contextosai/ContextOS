//! Keep only pointers to recent recoveries. The signed payloads, including
//! the reviewer's notes, are read on demand and never cached here.
use std::collections::VecDeque;

use contextos_audit::AuditEntry;
use serde::{Deserialize, Serialize};

#[derive(Clone, Debug, Serialize, Deserialize)]
pub(crate) struct Recovery {
    pub id: String,
    pub run: String,
    pub released_at: Option<String>,
    pub closed: bool,
    #[serde(default)]
    pub tower_linked: bool,
    pub through: u64,
    pub hash: String,
}

pub(super) fn observe(rows: &mut VecDeque<Recovery>, entry: &AuditEntry) {
    let released = entry.kind == "workload_quarantine_released";
    if !released && entry.kind != "escalation_resolved" {
        return;
    }
    let p = &entry.payload;
    let (Some(id), Some(run)) = (p["escalation_id"].as_str(), p["run_id"].as_str()) else {
        return;
    };
    if !id.starts_with("wq_") {
        return;
    }
    // A manual resolution can race the post-commit release confirmation.
    let prior = rows
        .iter()
        .position(|r| r.id == id && r.run == run)
        .and_then(|i| rows.remove(i));
    rows.push_front(Recovery {
        id: id.into(),
        run: run.into(),
        through: entry.sequence,
        hash: entry.record_hash.clone(),
        closed: !released || prior.as_ref().is_some_and(|r| r.closed),
        tower_linked: if released {
            p["tower_review"].is_object()
        } else {
            prior.as_ref().is_some_and(|r| r.tower_linked)
        },
        released_at: if released {
            Some(entry.emitted_at.clone())
        } else {
            prior.and_then(|r| r.released_at)
        },
    });
    rows.truncate(crate::dashboard::TOP);
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::fleet::tests::entry;
    use serde_json::json;

    #[test]
    fn only_confirmations_and_closures_update_the_bounded_history() {
        let mut rows = VecDeque::new();
        let payload = json!({"escalation_id":"wq_1","run_id":"r","reason":"private notes",
            "tower_review":{"sequence":1,"record_hash":"reference"}});
        observe(&mut rows, &entry(1, "workload_recovery_authorized", payload.clone()));
        assert!(rows.is_empty());
        observe(&mut rows, &entry(2, "workload_quarantine_released", payload.clone()));
        assert!(!rows[0].closed);
        observe(&mut rows, &entry(3, "escalation_resolved", payload.clone()));
        assert_eq!(rows.len(), 1);
        assert!(rows[0].closed && rows[0].tower_linked);
        assert_eq!(rows[0].through, 3);
        assert!(!serde_json::to_string(&rows).unwrap().contains("private"));
        rows.clear();
        observe(&mut rows, &entry(4, "escalation_resolved", payload.clone()));
        assert!(rows[0].released_at.is_none());
        observe(&mut rows, &entry(5, "workload_quarantine_released", payload));
        assert!(rows[0].closed && rows[0].released_at.is_some());
        for i in 6..20 {
            observe(
                &mut rows,
                &entry(
                    i,
                    "workload_quarantine_released",
                    json!({"escalation_id":format!("wq_{i}"), "run_id":"r"}),
                ),
            );
        }
        assert_eq!(rows.len(), crate::dashboard::TOP);
        assert_eq!(rows[0].through, 19);
    }
}
