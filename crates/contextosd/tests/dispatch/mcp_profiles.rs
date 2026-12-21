//! Stable MCP endpoints: `/v1/mcp/{profile}`, each session a run.

use std::sync::atomic::Ordering;

use contextosd::config::McpProfileConfig;
use serde_json::{Value, json};

use crate::api::documented;
use crate::harness::*;

async fn profile_world() -> World {
    let template = std::env::temp_dir().join(format!(
        "contextosd-profile-{}-{}.json",
        std::process::id(),
        SETUPS.fetch_add(1, Ordering::SeqCst)
    ));
    let mut body = run_body("run_template", 1200);
    body.as_object_mut().unwrap().remove("deadline");
    std::fs::write(&template, body.to_string()).unwrap();
    world_with(&ALL_CONTROLS, 1, |c| {
        c.mcp_profiles = vec![McpProfileConfig {
            id: "support".into(),
            run_template: template,
            tenant_id: None,
            session_minutes: 60,
        }];
    })
    .await
}

/// Sends one message, as a host with no executor generation does.
async fn send(w: &World, session: Option<&str>, message: &Value) -> reqwest::Response {
    let mut request = reqwest::Client::new()
        .post(format!("{}/v1/mcp/support", w.base))
        .bearer_auth("acme-key")
        .json(message);
    if let Some(session) = session {
        request = request.header("mcp-session-id", session);
    }
    request.send().await.unwrap()
}

async fn open(w: &World) -> String {
    let init = json!({"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": {"protocolVersion": "2025-06-18",
        "capabilities": {}, "clientInfo": {"name": "host", "version": "1"}}});
    let opened = send(w, None, &init).await;
    assert_eq!(opened.status(), 200);
    let session = opened.headers()["mcp-session-id"].to_str().unwrap().to_owned();
    let answer: Value = opened.json().await.unwrap();
    assert_eq!(answer["result"]["protocolVersion"], "2025-06-18");
    conforms("McpResponse", &answer);
    session
}

#[tokio::test]
async fn each_session_is_a_governed_run() {
    let w = profile_world().await;
    let list = json!({"jsonrpc": "2.0", "id": 2, "method": "tools/list"});
    // Without a session only initialize is accepted.
    let refused = send(&w, None, &list).await;
    assert_eq!(refused.status(), 400);
    for (method, status) in [
        ("post", 200),
        ("post", 400),
        ("post", 404),
        ("delete", 200),
        ("delete", 404),
    ] {
        documented(method, "/v1/mcp/{profile}", status);
    }
    assert_eq!(
        refused.json::<Value>().await.unwrap()["error"]["code"],
        "session_required"
    );

    let session = open(&w).await;
    assert!(session.starts_with("run_"), "{session}");
    assert_ne!(open(&w).await, session, "every session is its own run");

    let listed: Value = send(&w, Some(&session), &list).await.json().await.unwrap();
    let tools = listed["result"]["tools"].as_array().unwrap();
    assert!(
        tools.iter().any(|t| t["name"] == "adp_payments_issue_refund"),
        "{listed}"
    );

    let call = json!({"jsonrpc": "2.0", "id": 3, "method": "tools/call", "params": {"name": "adp_payments_issue_refund",
        "arguments": {"order_id": "ord_881", "customer_id": "cus_77", "amount_minor": 1200}}});
    let done: Value = send(&w, Some(&session), &call).await.json().await.unwrap();
    assert!(done["result"]["isError"] != true, "{done}");
    assert!(done["result"]["structuredContent"]["refund_id"].is_string(), "{done}");
    assert_eq!(w.provider_calls.load(Ordering::SeqCst), 1);

    // The run is an ordinary run: its status, under the session id.
    let status: Value = executor_client(2)
        .get(format!("{}/v1/runs/{session}", w.base))
        .bearer_auth("acme-key")
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(status["status"], "running", "{status}");

    // Ending the session completes the run; after that the session is gone.
    let ended = reqwest::Client::new()
        .delete(format!("{}/v1/mcp/support", w.base))
        .bearer_auth("acme-key")
        .header("mcp-session-id", &session)
        .send()
        .await
        .unwrap();
    assert_eq!(ended.status(), 200, "{}", ended.text().await.unwrap());
    assert_eq!(send(&w, Some(&session), &list).await.status(), 404);
    assert_eq!(send(&w, Some("run_unknown"), &list).await.status(), 404);
}

#[tokio::test]
async fn profiles_need_both_scopes_and_exist() {
    let w = profile_world().await;
    let init = json!({"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": {}});
    let missing = reqwest::Client::new()
        .post(format!("{}/v1/mcp/elsewhere", w.base))
        .bearer_auth("acme-key")
        .json(&init)
        .send()
        .await
        .unwrap();
    assert_eq!(missing.status(), 404);
    let anonymous = reqwest::Client::new()
        .post(format!("{}/v1/mcp/support", w.base))
        .json(&init)
        .send()
        .await
        .unwrap();
    assert_eq!(anonymous.status(), 401);
    // An evaluator may neither admit nor dispatch.
    let evaluator = reqwest::Client::new()
        .post(format!("{}/v1/mcp/support", w.base))
        .bearer_auth("judge-key")
        .json(&init)
        .send()
        .await
        .unwrap();
    assert_eq!(evaluator.status(), 403);
}

/// Interoperability with a host built on an MCP SDK, run by hand:
/// `CONTEXTOS_MCP_SDK_CLIENT="<absolute program> <script>" cargo test -p contextosd --test
/// dispatch sdk_host -- --ignored`. The client connects to `MCP_URL` with `MCP_TOKEN`,
/// lists the tools, calls `adp_payments_issue_refund` with order `ord_881`, customer
/// `cus_77` and 1200 minor units, ends the session and prints
/// `{"session", "tools", "result"}` as one JSON line.
#[tokio::test]
#[ignore = "needs a host built on an MCP SDK (CONTEXTOS_MCP_SDK_CLIENT)"]
async fn sdk_host_sessions_are_runs() {
    let Ok(line) = std::env::var("CONTEXTOS_MCP_SDK_CLIENT") else {
        return;
    };
    let w = profile_world().await;
    let mut words = line.split_whitespace();
    let output = tokio::process::Command::new(words.next().unwrap())
        .args(words)
        .env("MCP_URL", format!("{}/v1/mcp/support", w.base))
        .env("MCP_TOKEN", "acme-key")
        .output()
        .await
        .unwrap();
    let stdout = String::from_utf8_lossy(&output.stdout);
    assert!(
        output.status.success(),
        "{stdout}{}",
        String::from_utf8_lossy(&output.stderr)
    );
    let report: Value = serde_json::from_str(stdout.trim().lines().last().unwrap()).unwrap();
    assert!(
        report["result"]["structuredContent"]["refund_id"].is_string(),
        "{report}"
    );
    assert_eq!(w.provider_calls.load(Ordering::SeqCst), 1);
    let session = report["session"].as_str().unwrap();
    let status: Value = executor_client(2)
        .get(format!("{}/v1/runs/{session}", w.base))
        .bearer_auth("acme-key")
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(
        status["status"], "completed",
        "the host's DELETE completed the run: {status}"
    );
}

#[test]
fn profiles_are_checked_when_loaded() {
    let dir = std::env::temp_dir().join(format!("contextosd-profile-load-{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    let good = dir.join("good.json");
    std::fs::write(&good, run_body("run_t", 100).to_string()).unwrap();
    let partial = dir.join("partial.json");
    std::fs::write(
        &partial,
        json!({"pack_ref": "ctxpack.support@5.2.0", "request": {}}).to_string(),
    )
    .unwrap();
    let profile = |id: &str, path: &std::path::Path, minutes: u64| McpProfileConfig {
        id: id.into(),
        run_template: path.into(),
        tenant_id: None,
        session_minutes: minutes,
    };
    assert!(contextosd::mcp_profiles::load(&[profile("support", &good, 60)]).is_ok());
    for (configs, expected) in [
        (vec![profile("bad id/", &good, 60)], "not a valid id"),
        (vec![profile("support", &good, 0)], "session_minutes"),
        (vec![profile("support", &partial, 60)], "has no run_context"),
        (vec![profile("support", &dir.join("missing.json"), 60)], "missing.json"),
        (
            vec![profile("support", &good, 60), profile("support", &good, 60)],
            "listed twice",
        ),
    ] {
        let error = contextosd::mcp_profiles::load(&configs).unwrap_err();
        assert!(error.contains(expected), "{error}");
    }
}
