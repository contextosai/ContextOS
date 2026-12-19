//! A usage ceiling keeps counting however many calls a window holds (T64).

mod support;

use contextos_gateway::UsageKind;
use contextos_gateway::usage_ceilings::UsageCeiling;
use serde_json::json;
use support::*;

#[tokio::test]
async fn a_window_holds_more_calls_than_a_ledger_keeps_receipts() {
    let mut h = harness_with_limits("allow", Behavior::Confirm, 8, 1_000_000.0).await;
    let ceiling: UsageCeiling = serde_json::from_value(json!({"id": "agent-tokens", "resource": "tokens",
        "per": "agent", "limit": 1_000_000, "window_seconds": 86_400}))
    .unwrap();
    h.gateway.set_usage_ceilings(vec![ceiling]);
    // More settled calls than the 1,024 receipts a shared ledger keeps live at once:
    // settled receipts are archived as later calls settle, never refused as saturated.
    for _ in 0..1_100 {
        let reservation = h
            .gateway
            .reserve_usage(&h.admission, UsageKind::ModelCall, 1, 0)
            .await
            .unwrap();
        h.gateway
            .settle_usage(&h.admission, &reservation, Some((1, 0)), "meter", Some("m"))
            .await
            .unwrap();
    }
    assert!(
        h.gateway
            .reserve_usage(&h.admission, UsageKind::ModelCall, 1, 0)
            .await
            .is_ok()
    );
}

#[tokio::test]
async fn crossing_the_warning_level_is_recorded_once_per_window() {
    let mut h = harness_with_limits("allow", Behavior::Confirm, 8, 1_000_000.0).await;
    let ceiling: UsageCeiling = serde_json::from_value(json!({"id": "agent-tokens", "resource": "tokens",
        "per": "agent", "limit": 100, "window_seconds": 86_400, "warn_at_percent": 75}))
    .unwrap();
    h.gateway.set_usage_ceilings(vec![ceiling]);
    for _ in 0..7 {
        h.gateway
            .reserve_usage(&h.admission, UsageKind::ModelCall, 10, 0)
            .await
            .unwrap();
    }
    assert_eq!(warnings(&h).await.len(), 0, "70 of 100 is below 75%");
    // 80 and 90 of 100: past the level, reported once.
    for _ in 0..2 {
        h.gateway
            .reserve_usage(&h.admission, UsageKind::ModelCall, 10, 0)
            .await
            .unwrap();
    }
    let reported = warnings(&h).await;
    assert_eq!(reported.len(), 1, "{reported:?}");
    assert_eq!(reported[0]["ceiling_id"], "agent-tokens");
    assert_eq!(reported[0]["used"], 80);
    assert_eq!(reported[0]["limit"], 100);
    assert_eq!(reported[0]["agent_id"], h.admission.actor["principal_id"]);
}

async fn warnings(h: &Harness) -> Vec<serde_json::Value> {
    use contextos_store::AppendLog;
    h.audit
        .log()
        .range(&h.admission.tenant_id, 1, 1000)
        .await
        .unwrap()
        .into_iter()
        .filter(|r| r.body["kind"] == "usage_ceiling_near")
        .map(|r| r.body["payload"].clone())
        .collect()
}
