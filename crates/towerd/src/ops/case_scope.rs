//! Which incident cases a caller limited to some sources ([`crate::tenant_scope`]) may
//! see and change.
//!
//! A case is the organisation's record; it names its evidence only by its links. A
//! limited caller sees a case when it has at least one link and every link is inside
//! its scope: a run, audit entry or anomaly whose `source` it may see, an agent it may
//! see, a finding it may see (or one whose `source` it may see). A case with a link
//! outside the scope, or with none, answers as if it did not exist. A limited caller
//! opens cases and adds links only inside its scope, so its cases stay visible to it.

use std::collections::BTreeSet;

use serde_json::Value;

use crate::api::{ApiError, Caller};
use crate::tenant_scope::{self, Agents, Visible};

/// A limited caller's view of cases; `None` from [`CaseScope::of`] is everything.
pub(super) struct CaseScope {
    visible: Visible,
    agents: Agents,
    findings: BTreeSet<String>,
}

impl CaseScope {
    /// `None` for a caller who sees the whole organisation.
    pub(super) async fn of<S, L>(t: &crate::Tower<S, L>, c: &Caller) -> Result<Option<Self>, ApiError>
    where
        S: contextos_store::DocumentStore,
        L: contextos_store::AppendLog,
    {
        if c.scope.is_none() {
            return Ok(None);
        }
        let (snap, visible) = tenant_scope::snapshot(t, c).await?;
        let agents = visible.agents(&*t.fleet.read().await);
        Ok(Some(Self {
            visible,
            agents,
            findings: snap.findings.into_iter().map(|f| f.id).collect(),
        }))
    }

    pub(super) fn link(&self, link: &Value) -> bool {
        let reference = link["ref"].as_str().unwrap_or_default();
        let source = link["source"].as_str();
        let source_ok = source.is_some_and(|s| self.visible.source(s));
        match link["kind"].as_str() {
            Some("agent") => self.agents.has(reference) && source.is_none_or(|s| self.visible.source(s)),
            Some("finding") => self.findings.contains(reference) || source_ok,
            Some("run" | "audit_entry" | "anomaly") => source_ok,
            _ => false,
        }
    }

    pub(super) fn case(&self, case: &Value) -> bool {
        case["links"]
            .as_array()
            .is_some_and(|links| !links.is_empty() && links.iter().all(|l| self.link(l)))
    }
}

/// Whether `scope` (from [`CaseScope::of`]) lets its caller see `case`.
pub(super) fn sees(scope: Option<&CaseScope>, case: &Value) -> bool {
    scope.is_none_or(|s| s.case(case))
}

/// Refuses links a limited caller may not add: outside its scope, or none at all when
/// opening a case.
pub(super) fn check_links(scope: Option<&CaseScope>, links: &[Value]) -> Result<(), ApiError> {
    let Some(scope) = scope else {
        return Ok(());
    };
    if links.is_empty() {
        return Err(ApiError::bad(
            "with access limited to some sources, a case links at least one finding, run, audit entry, agent or anomaly in them",
        ));
    }
    if links.iter().any(|l| !scope.link(l)) {
        return Err(ApiError::not_found("linked evidence"));
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    fn scope() -> CaseScope {
        CaseScope {
            visible: Visible::only(["eu"]),
            agents: Agents::only(["acme/support"]),
            findings: BTreeSet::from(["rule:acme/support".to_owned()]),
        }
    }

    #[test]
    fn a_case_is_visible_when_every_link_is() {
        let s = scope();
        let case = |links: Value| json!({"links": links});
        assert!(s.case(&case(json!([{"kind": "run", "ref": "r1", "source": "eu"}]))));
        assert!(s.case(&case(json!([{"kind": "agent", "ref": "acme/support"},
            {"kind": "finding", "ref": "rule:acme/support"}]))));
        assert!(!s.case(&case(json!([]))));
        assert!(!s.case(&case(json!([{"kind": "run", "ref": "r1"}]))));
        assert!(!s.case(&case(json!([{"kind": "run", "ref": "r1", "source": "eu"},
            {"kind": "run", "ref": "r2", "source": "us"}]))));
        assert!(!s.case(&case(json!([{"kind": "agent", "ref": "acme/billing"}]))));
        assert!(!s.case(&case(json!([{"kind": "finding", "ref": "rule:acme/billing"}]))));
        assert!(sees(None, &case(json!([]))));
        assert!(check_links(Some(&s), &[]).is_err());
        assert!(check_links(Some(&s), &[json!({"kind": "audit_entry", "ref": "4", "source": "us"})]).is_err());
        assert!(check_links(Some(&s), &[json!({"kind": "audit_entry", "ref": "4", "source": "eu"})]).is_ok());
    }
}
