//! A governed tool call to an MCP server the gateway runs as a local process.

use std::collections::BTreeMap;
use std::sync::atomic::Ordering;

use contextosd::config::{McpProtocolConfig, McpStdioConfig};
use serde_json::Value;

use crate::harness::*;

fn python() -> String {
    std::env::var("PATH")
        .unwrap_or_default()
        .split(':')
        .map(|dir| format!("{dir}/python3"))
        .find(|p| std::path::Path::new(p).is_file())
        .expect("python3 is needed for the stdio test")
}

#[tokio::test]
async fn a_governed_refund_reaches_a_stdio_server() {
    let log = std::env::temp_dir().join(format!("contextosd-stdio-{}.jsonl", std::process::id()));
    let _ = std::fs::remove_file(&log);
    let w = world_with(&ALL_CONTROLS, 1, |c| {
        let adapter = &mut c.adapters[0];
        adapter.endpoint.clear();
        adapter.mcp_protocol = Some(McpProtocolConfig::Stdio);
        adapter.stdio = Some(McpStdioConfig {
            command: python(),
            args: vec![format!(
                "{}/../contextos-adapters/tests/fixtures/stdio_mcp_server.py",
                env!("CARGO_MANIFEST_DIR")
            )],
            env: BTreeMap::from([("LOG_FILE".into(), log.display().to_string())]),
            pass_env: vec![],
            cwd: None,
        });
    })
    .await;
    assert_eq!(admit(&w, &run_body("run_stdio", 1200)).await.status(), 201);
    let out = dispatch(&w, "run_stdio", &tool_call("run_stdio", "tc_1", 120_000)).await;
    assert_eq!(out["result"]["status"], "completed", "{out}");
    assert_eq!(out["result"]["output"]["refund_id"], "rf_stdio_1", "{out}");
    assert_eq!(
        w.provider_calls.load(Ordering::SeqCst),
        0,
        "the HTTP server was not called"
    );
    let sent: Vec<Value> = std::fs::read_to_string(&log)
        .unwrap()
        .lines()
        .map(|l| serde_json::from_str(l).unwrap())
        .collect();
    let call = sent.iter().find(|m| m["method"] == "tools/call").unwrap();
    assert_eq!(call["params"]["name"], "issue_refund");
    assert_eq!(call["params"]["arguments"]["amount_minor"], 120_000);
    assert!(
        call["params"]["_meta"]["io.contextos/operationId"].is_string(),
        "{call}"
    );
}
