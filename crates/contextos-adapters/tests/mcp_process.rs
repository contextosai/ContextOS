//! MCP servers run as local processes over stdio, against a small Python server
//! (`fixtures/stdio_mcp_server.py`).

use std::path::PathBuf;
use std::sync::atomic::{AtomicU32, Ordering};

use contextos_adapters::mcp_process::ProcessCommand;
use contextos_adapters::*;
use contextos_gateway::{Adapter, AdapterCall, CapabilityManifest, EffectOutcome};
use serde_json::{Value, json};

fn python() -> PathBuf {
    for dir in std::env::var("PATH").unwrap_or_default().split(':') {
        let candidate = PathBuf::from(dir).join("python3");
        if candidate.is_file() {
            return candidate;
        }
    }
    panic!("python3 is needed for the stdio tests");
}

/// A fresh message log for one test.
fn log_file() -> PathBuf {
    static N: AtomicU32 = AtomicU32::new(0);
    let dir = std::env::temp_dir().join(format!("contextos-stdio-{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    let path = dir.join(format!("log-{}.jsonl", N.fetch_add(1, Ordering::Relaxed)));
    let _ = std::fs::remove_file(&path);
    let _ = std::fs::remove_file(path.with_extension("jsonl.crashed"));
    path
}

fn command(log: &std::path::Path, version: &str) -> ProcessCommand {
    ProcessCommand {
        program: python(),
        args: vec![concat!(env!("CARGO_MANIFEST_DIR"), "/tests/fixtures/stdio_mcp_server.py").into()],
        env: vec![
            ("LOG_FILE".into(), log.display().to_string()),
            ("MCP_VERSION".into(), version.into()),
        ],
        cwd: None,
    }
}

fn adapter(log: &std::path::Path) -> McpAdapter {
    let policy = TransportPolicy {
        max_response_bytes: 64 * 1024,
        ..TransportPolicy::default()
    };
    McpAdapter::process(command(log, "2025-06-18"), policy, "contextos-test")
}

fn manifest(effect: &str, timeout_ms: u64) -> CapabilityManifest {
    serde_json::from_value(json!({
        "capability_id": "adp_payments.issue_refund", "capability_version": "3", "adapter_id": "adp_payments",
        "protocol_tool": "issue_refund", "purpose_id": "support.refund", "desired_effect": "refund_created",
        "action_risk": {"effect": effect, "authority": "service", "reversibility": "compensatable", "interaction": "api", "data_scope": "CONFIDENTIAL"},
        "approval_mode": "destructive",
        "recovery": {"strategy": "manual_reconcile", "max_attempts": 1, "retry_delays_seconds": []},
        "timeout_ms": timeout_ms, "reservation": {"tokens": 0, "tool_calls": 1, "replans": 0, "cost_units": 1},
        "adapter_ref": {}, "capability_ref": {},
    }))
    .unwrap()
}

fn call(attempt: &str, mode: &str) -> AdapterCall {
    AdapterCall {
        tenant_id: "acme".into(),
        run_id: "run_1".into(),
        trace_id: "4bf92f3577b34da6a3ce929d0e0e4736".into(),
        operation_id: "op_refund".into(),
        attempt_id: attempt.into(),
        action_digest: format!("sha256:{}", "a".repeat(64)),
        protocol_tool: "issue_refund".into(),
        arguments: json!({"mode": mode}),
        idempotency_key: Some("ctxos:op_refund".into()),
        deadline: "2026-10-20T10:00:05Z".into(),
        input: None,
        executor_generation: None,
    }
}

/// The messages the server received, in order.
fn received(log: &std::path::Path) -> Vec<Value> {
    std::fs::read_to_string(log)
        .unwrap_or_default()
        .lines()
        .map(|l| serde_json::from_str(l).unwrap())
        .collect()
}

fn methods(log: &std::path::Path) -> Vec<String> {
    received(log)
        .iter()
        .map(|m| m["method"].as_str().unwrap_or("(response)").to_owned())
        .collect()
}

#[tokio::test]
async fn one_process_serves_every_call_with_only_its_configured_environment() {
    let log = log_file();
    let a = adapter(&log);
    let first = a.invoke(&manifest("external_state", 5000), &call("a1", "ok")).await;
    assert_eq!(
        (first.outcome, first.definitive),
        (EffectOutcome::Confirmed, true),
        "{:?}",
        first.output
    );
    let second = a.invoke(&manifest("external_state", 5000), &call("a2", "ok")).await;
    assert_eq!(second.output["calls"], 2);
    assert_eq!(second.output["pid"], first.output["pid"], "the same process");
    // The gateway's environment is not passed on (Python may add a few of its own).
    let env: Vec<&str> = first.output["env"]
        .as_array()
        .unwrap()
        .iter()
        .filter_map(Value::as_str)
        .collect();
    assert!(
        env.contains(&"LOG_FILE") && !env.contains(&"PATH") && !env.contains(&"HOME"),
        "{env:?}"
    );
    assert_eq!(
        methods(&log),
        ["initialize", "notifications/initialized", "tools/call", "tools/call"]
    );
    let messages = received(&log);
    assert_eq!(messages[0]["params"]["capabilities"], json!({}));
    let meta = messages[2]["params"]["_meta"].as_object().unwrap();
    assert_eq!(meta["io.contextos/operationId"], "op_refund");
    assert!(
        meta.keys().all(|k| !k.starts_with("io.modelcontextprotocol/")),
        "{meta:?}"
    );
    assert_ne!(messages[2]["id"], "a1", "the adapter's own id goes on the wire");
    assert_eq!(a.list_tools().await.unwrap()[0]["name"], "issue_refund");
}

#[tokio::test]
async fn concurrent_calls_are_matched_and_server_pings_are_answered() {
    let log = log_file();
    let a = adapter(&log);
    let m = manifest("none", 5000);
    let (c1, c2, c3) = (call("p1", "ping_first"), call("p2", "ok"), call("p3", "ok"));
    let (r1, r2, r3) = tokio::join!(a.invoke(&m, &c1), a.invoke(&m, &c2), a.invoke(&m, &c3));
    assert_eq!(r1.output["pinged"], true, "{:?}", r1.output);
    let mut counts = [
        r2.output["calls"].as_u64().unwrap(),
        r3.output["calls"].as_u64().unwrap(),
    ];
    counts.sort_unstable();
    assert_eq!(counts, [1, 2]);
    assert!(
        received(&log)
            .iter()
            .any(|m| m["id"] == "server-ping" && m["result"] == json!({}))
    );
}

#[tokio::test]
async fn a_process_that_exits_is_restarted_and_effectful_calls_are_not_resent() {
    let log = log_file();
    let a = adapter(&log);
    let r = a.invoke(&manifest("external_state", 5000), &call("a1", "crash")).await;
    assert_eq!((r.outcome, r.definitive), (EffectOutcome::Unknown, false));
    assert_eq!(
        methods(&log).iter().filter(|m| *m == "tools/call").count(),
        1,
        "not sent again"
    );
    let r = a.invoke(&manifest("external_state", 5000), &call("a2", "ok")).await;
    assert_eq!(r.outcome, EffectOutcome::Confirmed, "a new process");
    assert_eq!(methods(&log).iter().filter(|m| *m == "initialize").count(), 2);

    // A read-only call whose process exits is sent once more to a new one.
    let log = log_file();
    let a = adapter(&log);
    let r = a.invoke(&manifest("none", 5000), &call("r1", "crash_once")).await;
    assert_eq!(
        (r.outcome, r.definitive),
        (EffectOutcome::Confirmed, true),
        "{:?}",
        r.output
    );
    assert_eq!(methods(&log).iter().filter(|m| *m == "tools/call").count(), 2);
}

#[tokio::test]
async fn a_call_that_times_out_is_unknown_and_cancelled() {
    let log = log_file();
    let a = adapter(&log);
    let r = a.invoke(&manifest("external_state", 300), &call("a1", "hang")).await;
    assert_eq!((r.outcome, r.definitive), (EffectOutcome::Unknown, false));
    // The process is still good for the next call.
    let r = a.invoke(&manifest("external_state", 5000), &call("a2", "ok")).await;
    assert_eq!(r.outcome, EffectOutcome::Confirmed);
    let messages = received(&log);
    let hung = messages.iter().find(|m| m["method"] == "tools/call").unwrap()["id"].clone();
    let cancel = messages
        .iter()
        .find(|m| m["method"] == "notifications/cancelled")
        .unwrap();
    assert_eq!(cancel["params"]["requestId"], hung);
}

#[tokio::test]
async fn an_oversized_line_stops_the_process() {
    let log = log_file();
    let a = adapter(&log);
    let r = a.invoke(&manifest("external_state", 5000), &call("a1", "huge")).await;
    assert_eq!((r.outcome, r.definitive), (EffectOutcome::Unknown, false));
    let r = a.invoke(&manifest("external_state", 5000), &call("a2", "ok")).await;
    assert_eq!(r.outcome, EffectOutcome::Confirmed);
    assert_eq!(methods(&log).iter().filter(|m| *m == "initialize").count(), 2);
}

#[tokio::test]
async fn a_server_that_cannot_start_dispatches_nothing() {
    let log = log_file();
    let policy = TransportPolicy::default();
    // An unsupported protocol version fails the handshake.
    let a = McpAdapter::process(command(&log, "1999-01-01"), policy.clone(), "t");
    let r = a.invoke(&manifest("external_state", 5000), &call("a1", "ok")).await;
    assert_eq!((r.outcome, r.definitive), (EffectOutcome::NotDispatched, true));
    // So does a program that does not exist; failed starts are not retried at once.
    let missing = ProcessCommand {
        program: "/nonexistent/mcp-server".into(),
        ..command(&log, "2025-06-18")
    };
    let a = McpAdapter::process(missing, policy, "t");
    for attempt in ["b1", "b2"] {
        let r = a.invoke(&manifest("external_state", 5000), &call(attempt, "ok")).await;
        assert_eq!(r.outcome, EffectOutcome::NotDispatched);
    }
    assert_eq!(methods(&log).iter().filter(|m| *m == "tools/call").count(), 0);
}

/// Interoperability with a stdio server built on an MCP SDK, run by hand:
/// `CONTEXTOS_MCP_SDK_STDIO="<absolute program> <script>" cargo test -p contextos-adapters
/// --test mcp_process -- --ignored`. The server has a tool `issue_refund` returning
/// `{refund_id, count, secret_seen}`, where `secret_seen` says whether `REFUND_TOKEN`
/// in its environment is `t0ken`.
#[tokio::test]
#[ignore = "needs a stdio server built on an MCP SDK (CONTEXTOS_MCP_SDK_STDIO)"]
async fn interoperates_with_an_sdk_stdio_server() {
    let Ok(line) = std::env::var("CONTEXTOS_MCP_SDK_STDIO") else {
        return;
    };
    let mut words = line.split_whitespace().map(str::to_owned);
    let command = ProcessCommand {
        program: words.next().unwrap().into(),
        args: words.collect(),
        env: vec![("REFUND_TOKEN".into(), "t0ken".into())],
        cwd: None,
    };
    let a = McpAdapter::process(command, TransportPolicy::default(), "contextos-test");
    assert!(
        a.list_tools()
            .await
            .unwrap()
            .iter()
            .any(|t| t["name"] == "issue_refund")
    );
    let mut sdk_call = call("sdk-1", "ok");
    sdk_call.arguments = json!({"order_id": "ord_881"});
    let r = a.invoke(&manifest("external_state", 5000), &sdk_call).await;
    assert_eq!(
        (r.outcome, r.definitive),
        (EffectOutcome::Confirmed, true),
        "{:?}",
        r.output
    );
    assert_eq!(r.output["refund_id"], "rf_ord_881");
    assert_eq!(r.output["secret_seen"], true);
    sdk_call.attempt_id = "sdk-2".into();
    let r = a.invoke(&manifest("external_state", 5000), &sdk_call).await;
    assert_eq!(r.output["count"], 2, "one process for both calls");
}
