//! MCP resources and prompts on a run's endpoint, governed like tool calls.

use std::sync::atomic::Ordering;

use serde_json::{Value, json};

use crate::harness::*;

/// The resource and prompt manifests, written for one test.
fn manifests() -> Vec<std::path::PathBuf> {
    let n = SETUPS.fetch_add(1, Ordering::SeqCst);
    let dir = std::env::temp_dir().join(format!("contextosd-reads-{}-{n}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    let base = |capability: &str, tool: &str, primitive: &str, schema: Value| {
        json!({
            "capability_id": format!("adp_payments.{capability}"), "capability_version": "1", "adapter_id": "adp_payments",
            "protocol_tool": tool, "mcp_primitive": primitive, "purpose_id": "support.refund", "desired_effect": "read",
            "action_risk": {"effect": "none", "authority": "service", "reversibility": "read_only", "interaction": "api", "data_scope": "CONFIDENTIAL"},
            "approval_mode": "read_only", "resource_pointers": [],
            "recovery": {"strategy": "manual_reconcile", "max_attempts": 1, "retry_delays_seconds": []},
            "timeout_ms": 2000, "reservation": {"tokens": 0, "tool_calls": 1, "replans": 0, "cost_units": 1},
            "adapter_ref": artifact("adapter", "payments@3"), "capability_ref": artifact("capability", &format!("{capability}@1")),
            "description": format!("The {capability}."),
            "input_schema": schema,
        })
    };
    let files = [
        (
            "read_order",
            base(
                "read_order",
                "orders://{order_id}",
                "resource",
                json!({"type": "object", "additionalProperties": false,
                "required": ["order_id"], "properties": {"order_id": {"type": "string", "pattern": "^ord_[a-z0-9]+$"}}}),
            ),
        ),
        (
            "refund_reply",
            base(
                "refund_reply",
                "refund_reply",
                "prompt",
                json!({"type": "object", "additionalProperties": false,
                "required": ["customer_id"], "properties": {"customer_id": {"type": "string", "description": "Who to write to"}}}),
            ),
        ),
    ];
    files
        .into_iter()
        .map(|(name, manifest)| {
            let path = dir.join(format!("{name}.json"));
            std::fs::write(&path, manifest.to_string()).unwrap();
            path
        })
        .collect()
}

async fn rpc(w: &World, run: &str, method: &str, params: Value) -> Value {
    executor_client(2)
        .post(format!("{}/v1/runs/{run}/mcp", w.base))
        .bearer_auth("acme-key")
        .json(&json!({"jsonrpc": "2.0", "id": 7, "method": method, "params": params}))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap()
}

#[tokio::test]
async fn resources_and_prompts_are_listed_and_read_through_governance() {
    let w = world_with(&ALL_CONTROLS, 1, |c| c.capabilities.extend(manifests())).await;
    let mut body = run_body("run_reads", 1200);
    body["pack_ref"] = json!("ctxpack.support@5.5.0");
    let admitted = admit(&w, &body).await;
    assert_eq!(admitted.status(), 201, "{}", admitted.text().await.unwrap());

    let init = rpc(&w, "run_reads", "initialize", json!({"protocolVersion": "2025-11-25"})).await;
    assert!(
        init["result"]["capabilities"]["resources"].is_object()
            && init["result"]["capabilities"]["prompts"].is_object()
    );
    // Tools list only tools.
    let tools = rpc(&w, "run_reads", "tools/list", json!({})).await;
    let names: Vec<&str> = tools["result"]["tools"]
        .as_array()
        .unwrap()
        .iter()
        .filter_map(|t| t["name"].as_str())
        .collect();
    assert_eq!(names, ["adp_payments_issue_refund"], "{tools}");

    let templates = rpc(&w, "run_reads", "resources/templates/list", json!({})).await;
    assert_eq!(
        templates["result"]["resourceTemplates"][0]["uriTemplate"], "orders://{order_id}",
        "{templates}"
    );
    assert_eq!(
        rpc(&w, "run_reads", "resources/list", json!({})).await["result"]["resources"],
        json!([])
    );

    let read = rpc(&w, "run_reads", "resources/read", json!({"uri": "orders://ord_881"})).await;
    assert_eq!(read["result"]["contents"][0]["uri"], "orders://ord_881", "{read}");
    assert!(read["result"]["_meta"]["io.contextos/operationId"].is_string());

    // The reviewed schema still applies: this order id is refused before any read.
    let refused = rpc(&w, "run_reads", "resources/read", json!({"uri": "orders://ORD%20881"})).await;
    assert_eq!(refused["error"]["code"], -32010, "{refused}");
    assert!(
        refused["error"]["data"]["reason_codes"]
            .as_array()
            .is_some_and(|r| !r.is_empty()),
        "{refused}"
    );
    // A server error is passed on as a refusal: nothing was read.
    let missing = rpc(
        &w,
        "run_reads",
        "resources/read",
        json!({"uri": "orders://ord_missing"}),
    )
    .await;
    assert_eq!(missing["error"]["code"], -32010, "{missing}");
    let unknown = rpc(&w, "run_reads", "resources/read", json!({"uri": "files:///etc/passwd"})).await;
    assert_eq!(unknown["error"]["code"], -32002, "{unknown}");

    let prompts = rpc(&w, "run_reads", "prompts/list", json!({})).await;
    let prompt = &prompts["result"]["prompts"][0];
    assert_eq!(prompt["name"], "adp_payments_refund_reply", "{prompts}");
    assert_eq!(
        prompt["arguments"],
        json!([{"name": "customer_id", "required": true, "description": "Who to write to"}])
    );
    let got = rpc(
        &w,
        "run_reads",
        "prompts/get",
        json!({"name": "adp_payments_refund_reply",
        "arguments": {"customer_id": "cus_77"}}),
    )
    .await;
    assert_eq!(
        got["result"]["messages"][0]["content"]["text"], "Write to cus_77 about their refund.",
        "{got}"
    );
    assert_eq!(got["result"]["description"], "Refund reply");
    // A prompt is not a tool.
    let as_tool = rpc(
        &w,
        "run_reads",
        "tools/call",
        json!({"name": "adp_payments_refund_reply", "arguments": {}}),
    )
    .await;
    assert_eq!(as_tool["error"]["code"], -32602, "{as_tool}");

    // Each read is in the audit chain like any tool call.
    let audit: Value = executor_client(2)
        .get(format!("{}/v1/audit/entries?from=1&limit=500", w.base))
        .bearer_auth("acme-key")
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    let text = audit.to_string();
    assert!(
        text.contains("adp_payments.read_order") && text.contains("adp_payments.refund_reply"),
        "{text}"
    );
    assert_eq!(w.provider_calls.load(Ordering::SeqCst), 0, "no tool was called");
}
