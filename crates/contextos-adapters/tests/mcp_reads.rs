//! Resource and prompt capabilities against a server built on an MCP SDK, run by hand:
//! `CONTEXTOS_MCP_SDK_URL=http://127.0.0.1:<port> cargo test -p contextos-adapters --test
//! mcp_reads -- --ignored`. The server serves MCP with sessions at `/mcp`, a resource
//! template `orders://{order_id}` answering `{order_id, status}` as JSON text, and a
//! prompt `refund_reply` with the argument `customer_id`.

use std::sync::Arc;

use contextos_adapters::*;
use contextos_gateway::{Adapter, AdapterCall, CapabilityManifest, EffectOutcome};
use serde_json::{Value, json};

fn manifest(tool: &str, primitive: &str) -> CapabilityManifest {
    serde_json::from_value(json!({
        "capability_id": "adp_orders.read", "capability_version": "1", "adapter_id": "adp_orders",
        "protocol_tool": tool, "mcp_primitive": primitive, "purpose_id": "support.refund", "desired_effect": "read",
        "action_risk": {"effect": "none", "authority": "service", "reversibility": "read_only", "interaction": "api", "data_scope": "CONFIDENTIAL"},
        "approval_mode": "read_only",
        "recovery": {"strategy": "manual_reconcile", "max_attempts": 1, "retry_delays_seconds": []},
        "timeout_ms": 5000, "reservation": {"tokens": 0, "tool_calls": 1, "replans": 0, "cost_units": 1},
        "adapter_ref": {}, "capability_ref": {},
    }))
    .unwrap()
}

fn call(attempt: &str, arguments: Value) -> AdapterCall {
    AdapterCall {
        tenant_id: "acme".into(),
        run_id: "run_1".into(),
        trace_id: "4bf92f3577b34da6a3ce929d0e0e4736".into(),
        operation_id: format!("op_{attempt}"),
        attempt_id: attempt.into(),
        action_digest: format!("sha256:{}", "a".repeat(64)),
        protocol_tool: String::new(),
        arguments,
        idempotency_key: None,
        deadline: "2026-10-20T10:00:05Z".into(),
        input: None,
        executor_generation: None,
    }
}

#[tokio::test]
#[ignore = "needs a server built on an MCP SDK (CONTEXTOS_MCP_SDK_URL)"]
async fn reads_resources_and_prompts_from_an_sdk_server() {
    let Ok(base) = std::env::var("CONTEXTOS_MCP_SDK_URL") else {
        return;
    };
    let policy = TransportPolicy {
        allow_loopback_http: true,
        ..TransportPolicy::default()
    };
    let a = McpAdapter::new(
        &format!("{base}/mcp"),
        policy,
        Arc::new(NoCredentials),
        "contextos-test",
    )
    .unwrap()
    .with_sessions();
    let r = a
        .invoke(
            &manifest("orders://{order_id}", "resource"),
            &call("r1", json!({"order_id": "ord 881"})),
        )
        .await;
    assert_eq!(
        (r.outcome, r.definitive),
        (EffectOutcome::Confirmed, true),
        "{:?}",
        r.output
    );
    let content = &r.output["contents"][0];
    assert_eq!(content["uri"], "orders://ord%20881");
    let text: Value = serde_json::from_str(content["text"].as_str().unwrap()).unwrap();
    assert_eq!(
        text["order_id"], "ord%20881",
        "the SDK hands the template variable over still encoded"
    );

    let r = a
        .invoke(
            &manifest("refund_reply", "prompt"),
            &call("p1", json!({"customer_id": "cus_77"})),
        )
        .await;
    assert_eq!(r.outcome, EffectOutcome::Confirmed, "{:?}", r.output);
    assert_eq!(
        r.output["messages"][0]["content"]["text"],
        "Write to cus_77 about their refund."
    );

    // An unknown prompt is an error from the server: nothing was read.
    let r = a
        .invoke(&manifest("no_such_prompt", "prompt"), &call("p2", json!({})))
        .await;
    assert_eq!(
        (r.outcome, r.definitive),
        (EffectOutcome::NotApplied, true),
        "{:?}",
        r.output
    );
}
