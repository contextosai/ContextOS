//! Operational notifications: the incidents an on-call operator acts on, delivered
//! like escalations (from the audit chain, at least once, signed CloudEvents).
//!
//! A webhook subscribes with `events`. The default, `["escalation"]`, keeps the
//! behaviour of earlier releases. Each event carries identifiers, counts and the
//! operator who acted, never tool arguments or justification text.

use serde::{Deserialize, Serialize};
use serde_json::{Value, json};

/// A family of notified audit entries.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize, Serialize, schemars::JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum NotifyEvent {
    /// `escalation_opened`, `escalation_resolved`: a decision is waiting for people.
    Escalation,
    /// `circuit_breaker_tripped`: a breaker opened (and, with `trip = "revoke"`, revoked).
    CircuitBreaker,
    /// `revocation`, `revocation_restored`: the kill switch stopped or restored a target;
    /// `api_key_revoked`: an API key was revoked.
    Revocation,
    /// `break_glass_opened`, `break_glass_closed`: an emergency grant lifted guards.
    BreakGlass,
    /// `upstream_quarantine_released`: an operator released a quarantined upstream tool.
    Quarantine,
    /// `approval_timed_out`: an approval was not decided in time.
    ApprovalTimeout,
    /// `usage_ceiling_near`: a usage ceiling reached its warning level this window.
    UsageCeiling,
}

pub fn default_events() -> Vec<NotifyEvent> {
    vec![NotifyEvent::Escalation]
}

/// The family and the payload fields carried for an operational audit entry kind.
fn operational(kind: &str) -> Option<(NotifyEvent, &'static [&'static str])> {
    Some(match kind {
        "circuit_breaker_tripped" => (
            NotifyEvent::CircuitBreaker,
            &[
                "breaker_id",
                "scope",
                "target",
                "count",
                "estimate",
                "threshold",
                "window_seconds",
                "trip",
                "run_id",
            ],
        ),
        "revocation" | "revocation_restored" => (NotifyEvent::Revocation, &["kind", "target", "operator"]),
        "api_key_revoked" => (
            NotifyEvent::Revocation,
            &["key_id", "key_sha256_prefix", "principal_id", "revoked_by"],
        ),
        "break_glass_opened" => (
            NotifyEvent::BreakGlass,
            &[
                "grant_id",
                "capabilities",
                "lifts",
                "incident_ref",
                "opened_by",
                "expires_at",
            ],
        ),
        "break_glass_closed" => (NotifyEvent::BreakGlass, &["grant_id", "closed_by"]),
        "upstream_quarantine_released" => (
            NotifyEvent::Quarantine,
            &["capability_id", "pinned", "observed", "since", "operator"],
        ),
        "approval_timed_out" => (
            NotifyEvent::ApprovalTimeout,
            &[
                "run_id",
                "operation_id",
                "capability_id",
                "approval_request_id",
                "waited_seconds",
                "on_timeout",
            ],
        ),
        "usage_ceiling_near" => (
            NotifyEvent::UsageCeiling,
            &[
                "ceiling_id",
                "per",
                "agent_id",
                "resource",
                "limit",
                "used",
                "warn_at_percent",
                "window_ends_unix",
            ],
        ),
        _ => return None,
    })
}

/// The CloudEvent for an operational audit entry a webhook subscribed to.
#[must_use]
pub fn event(entry: &Value, events: &[NotifyEvent]) -> Option<Value> {
    let kind = entry["kind"].as_str()?;
    let (family, fields) = operational(kind)?;
    if !events.contains(&family) {
        return None;
    }
    let tenant = entry["tenant_id"].as_str()?;
    let payload = &entry["payload"];
    let mut data = json!({"tenant_id": tenant, "audit_sequence": entry["sequence"]});
    for field in fields {
        if !payload[field].is_null() {
            data[*field] = payload[field].clone();
        }
    }
    let subject = [
        "ceiling_id",
        "breaker_id",
        "target",
        "grant_id",
        "capability_id",
        "approval_request_id",
    ]
    .iter()
    .find_map(|f| payload[f].as_str())
    .unwrap_or(tenant);
    Some(json!({
        "specversion": "1.0",
        "id": format!("{tenant}:{}", entry["sequence"]),
        "source": "contextosd",
        "type": format!("io.contextos.{}", kind.replace('_', ".")),
        "subject": subject,
        "time": entry["emitted_at"],
        "datacontenttype": "application/json",
        "data": data,
    }))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn subscribed_operational_entries_become_events_without_free_text() {
        let tripped = json!({"kind": "circuit_breaker_tripped", "tenant_id": "t1", "sequence": 9,
            "emitted_at": "2026-12-19T00:00:00Z",
            "payload": {"breaker_id": "refund_burst", "scope": "agent", "target": "agt_1", "count": "effects",
                "estimate": 41, "threshold": 40, "window_seconds": 60, "trip": "revoke", "run_id": "run_1"}});
        assert!(
            event(&tripped, &default_events()).is_none(),
            "escalations only by default"
        );
        let e = event(&tripped, &[NotifyEvent::CircuitBreaker]).unwrap();
        assert_eq!(e["type"], "io.contextos.circuit.breaker.tripped");
        assert_eq!(e["subject"], "refund_burst");
        assert_eq!(e["data"]["threshold"], 40);
        assert_eq!(e["id"], "t1:9");

        let opened = json!({"kind": "break_glass_opened", "tenant_id": "t1", "sequence": 10,
            "payload": {"grant_id": "bg_1", "lifts": ["change_window"], "justification": "secret detail",
                "opened_by": "ops", "expires_at": "2026-12-19T01:00:00Z"}});
        let e = event(&opened, &[NotifyEvent::BreakGlass]).unwrap();
        assert_eq!(e["data"]["grant_id"], "bg_1");
        assert!(e["data"].get("justification").is_none());

        let revoked = json!({"kind": "revocation", "tenant_id": "t1", "sequence": 11,
            "payload": {"kind": "agent", "target": "agt_1", "reason": "free text", "operator": "ops"}});
        let e = event(&revoked, &[NotifyEvent::Revocation]).unwrap();
        assert_eq!(e["type"], "io.contextos.revocation");
        assert!(e["data"].get("reason").is_none());

        let near = json!({"kind": "usage_ceiling_near", "tenant_id": "t1", "sequence": 12,
            "payload": {"ceiling_id": "agent-tokens", "per": "agent", "agent_id": "agt_1", "resource": "tokens",
                "limit": 100, "used": 80, "warn_at_percent": 80, "window_ends_unix": 1_766_188_800_u64}});
        let e = event(&near, &[NotifyEvent::UsageCeiling]).unwrap();
        assert_eq!(e["type"], "io.contextos.usage.ceiling.near");
        assert_eq!(e["subject"], "agent-tokens");
        assert_eq!(e["data"]["used"], 80);
        assert!(
            event(
                &json!({"kind": "run_admitted", "tenant_id": "t1", "payload": {}}),
                &[NotifyEvent::Revocation]
            )
            .is_none()
        );
    }
}
