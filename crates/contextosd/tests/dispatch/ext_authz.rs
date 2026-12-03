//! Envoy / agentgateway HTTP `ext_authz` backend (`POST /v1/ext-authz`).

use serde_json::{Value, json};

use crate::harness::*;

#[tokio::test]
async fn ext_authz_allows_and_forbids_envelopes_mcp_and_raw_arguments() {
    let w = world(&ALL_CONTROLS).await;
    assert_eq!(admit(&w, &run_body("run_ext_ok", 1200)).await.status(), 201);
    assert_eq!(admit(&w, &run_body("run_ext_big", 4200)).await.status(), 201);

    let client = reqwest::Client::new();

    // 1. Native tool-call envelope allowed -> 200 OK with check-only headers.
    let call = tool_call("run_ext_ok", "tc_ext_1", 120_000);
    let resp = client
        .post(format!("{}/v1/ext-authz", w.base))
        .bearer_auth("acme-key")
        .header("ContextOS-Run-Id", "run_ext_ok")
        .json(&call)
        .send()
        .await
        .unwrap();
    assert_eq!(resp.status(), 200);
    assert_eq!(resp.headers().get("x-contextos-verdict").unwrap(), "allow");
    assert_eq!(resp.headers().get("x-contextos-check-only").unwrap(), "true");
    assert!(resp.headers().contains_key("x-contextos-action-digest"));
    assert!(resp.headers().contains_key("x-contextos-not-evaluated"));
    assert!(resp.headers().contains_key("x-contextos-audit-sequence"));
    let body: Value = resp.json().await.unwrap();
    conforms("ToolCallCheck", &body);
    assert_eq!(body["check"]["status"], "allowed");

    // 2. MCP JSON-RPC `tools/call` allowed -> 200 OK.
    let mcp_call = json!({
        "jsonrpc": "2.0",
        "id": 1,
        "method": "tools/call",
        "params": {
            "name": "adp_payments_issue_refund",
            "arguments": {"order_id": "ord_881", "customer_id": "cus_77", "amount_minor": 120_000},
            "_meta": {
                "io.contextos/idempotencyKey": "mcp_ext_1",
                "io.contextos/evidenceRefs": ["kg:order:ord_881#snapshot_kg_2026_05_03_T0930"]
            }
        }
    });
    let resp = client
        .post(format!("{}/v1/ext-authz", w.base))
        .bearer_auth("acme-key")
        .header("ContextOS-Run-Id", "run_ext_ok")
        .json(&mcp_call)
        .send()
        .await
        .unwrap();
    assert_eq!(resp.status(), 200);
    assert_eq!(resp.headers().get("x-contextos-verdict").unwrap(), "allow");

    // 3. Approval-requiring call -> 403 Forbidden with approval_required verdict header.
    let big_call = tool_call("run_ext_big", "tc_ext_big", 420_000);
    let resp = client
        .post(format!("{}/v1/ext-authz", w.base))
        .bearer_auth("acme-key")
        .header("ContextOS-Run-Id", "run_ext_big")
        .json(&big_call)
        .send()
        .await
        .unwrap();
    assert_eq!(resp.status(), 403);
    assert_eq!(resp.headers().get("x-contextos-verdict").unwrap(), "approval_required");
    assert_eq!(resp.headers().get("x-contextos-check-only").unwrap(), "true");
    let body: Value = resp.json().await.unwrap();
    assert_eq!(body["check"]["status"], "approval_required");

    // 4. Plain JSON arguments with ContextOS-Capability header.
    let resp = client
        .post(format!("{}/v1/ext-authz", w.base))
        .bearer_auth("acme-key")
        .header("ContextOS-Run-Id", "run_ext_ok")
        .header("ContextOS-Capability", "adp_payments.issue_refund")
        .json(&json!({"order_id": "ord_881", "customer_id": "cus_77", "amount_minor": 120_000}))
        .send()
        .await
        .unwrap();
    assert_eq!(resp.status(), 200);
    assert_eq!(resp.headers().get("x-contextos-verdict").unwrap(), "allow");

    // 5. Envoy `path_prefix` appends the original path; the check ignores it.
    let resp = client
        .post(format!("{}/v1/ext-authz/mcp/tools", w.base))
        .bearer_auth("acme-key")
        .header("ContextOS-Run-Id", "run_ext_ok")
        .json(&mcp_call)
        .send()
        .await
        .unwrap();
    assert_eq!(resp.status(), 200);
    assert_eq!(resp.headers().get("x-contextos-verdict").unwrap(), "allow");
    assert_eq!(resp.headers().get("x-contextos-check-only").unwrap(), "true");
}

#[tokio::test]
async fn ext_authz_fails_closed_on_mismatched_capability_missing_run_or_unsupported_mcp() {
    let w = world(&ALL_CONTROLS).await;
    assert_eq!(admit(&w, &run_body("run_ext_fail", 1200)).await.status(), 201);
    let client = reqwest::Client::new();

    // Missing ContextOS-Run-Id header -> 400.
    let resp = client
        .post(format!("{}/v1/ext-authz", w.base))
        .bearer_auth("acme-key")
        .json(&tool_call("run_ext_fail", "tc_1", 10_000))
        .send()
        .await
        .unwrap();
    assert_eq!(resp.status(), 400);

    // Header capability disagrees with body capability -> 422 capability_mismatch.
    let resp = client
        .post(format!("{}/v1/ext-authz", w.base))
        .bearer_auth("acme-key")
        .header("ContextOS-Run-Id", "run_ext_fail")
        .header("ContextOS-Capability", "other.capability")
        .json(&tool_call("run_ext_fail", "tc_1", 10_000))
        .send()
        .await
        .unwrap();
    assert_eq!(resp.status(), 422);

    // Non-tools/call MCP JSON-RPC method -> 422 unsupported_mcp_method (never fails open).
    let resp = client
        .post(format!("{}/v1/ext-authz", w.base))
        .bearer_auth("acme-key")
        .header("ContextOS-Run-Id", "run_ext_fail")
        .json(&json!({"jsonrpc": "2.0", "id": 1, "method": "tools/list", "params": {}}))
        .send()
        .await
        .unwrap();
    assert_eq!(resp.status(), 422);

    // Stale executor generation -> 403 Forbidden.
    let resp = client
        .post(format!("{}/v1/ext-authz", w.base))
        .bearer_auth("acme-key")
        .header("ContextOS-Run-Id", "run_ext_fail")
        .header("ContextOS-Executor-Generation", "1")
        .json(&tool_call("run_ext_fail", "tc_1", 10_000))
        .send()
        .await
        .unwrap();
    assert_eq!(resp.status(), 403);
    assert_eq!(resp.headers().get("x-contextos-verdict").unwrap(), "rejected");
}

#[tokio::test]
async fn ext_authz_envelope_claims_cannot_lower_the_approval_needed() {
    let w = world(&ALL_CONTROLS).await;
    assert_eq!(admit(&w, &run_body("run_ext_claims", 4200)).await.status(), 201);
    let client = reqwest::Client::new();
    let check = |body: Value| {
        client
            .post(format!("{}/v1/ext-authz", w.base))
            .bearer_auth("acme-key")
            .header("ContextOS-Run-Id", "run_ext_claims")
            .json(&body)
            .send()
    };

    // Declaring the lowest mode does not waive the approval policy requires.
    let mut call = tool_call("run_ext_claims", "tc_claims_1", 420_000);
    call["approval_mode_requested"] = json!("read_only");
    call["approval_mode_effective"] = json!("read_only");
    let resp = check(call).await.unwrap();
    assert_eq!(resp.status(), 403);
    assert_eq!(resp.headers().get("x-contextos-verdict").unwrap(), "approval_required");

    // Understating the capability's ceiling, or claiming another principal, is refused.
    let mut call = tool_call("run_ext_claims", "tc_claims_2", 420_000);
    call["approval_mode_highest"] = json!("read_only");
    let body: Value = check(call).await.unwrap().json().await.unwrap();
    assert_eq!(body["check"]["reason_codes"][0], "approval_mode_mismatch", "{body}");
    let mut call = tool_call("run_ext_claims", "tc_claims_3", 420_000);
    call["principal_chain"] = json!([{"kind": "agent", "id": "agt_other"}]);
    let body: Value = check(call).await.unwrap().json().await.unwrap();
    assert_eq!(body["check"]["reason_codes"][0], "principal_chain_mismatch", "{body}");
}
