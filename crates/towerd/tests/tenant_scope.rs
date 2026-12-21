//! The tenant boundary end to end: two runtimes, a caller limited to each, and an
//! organisation-wide one. A limited caller sees and acts on its sources only, an
//! agent that also runs elsewhere stays hidden, and every route not yet scoped is
//! refused.

mod harness;

use std::sync::Arc;

use contextos_audit::AuditSigner;
use contextos_store::{MemoryLog, MemoryStore};
use contextosd::auth::hash_api_key;
use harness::{call, runtime};
use serde_json::{Value, json};
use towerd::source::Source;
use towerd::{Config, Tower, api, collector};

const AT: &str = "2026-10-21T10:00:00.000000Z";

fn admitted(run: &str, agent: &str) -> (&'static str, Value, &'static str) {
    (
        "run_admitted",
        json!({"run_id": run, "trace_id": format!("trace_{run}"), "agent_id": agent,
            "pack_ref": "ctxpack.support@5.2.0", "intent": "support.refund", "profiles": ["contextos.core"],
            "required_controls": [], "admitted_by": "svc", "surfaced_capabilities": ["adp_payments.issue_refund"]}),
        AT,
    )
}

async fn tower(eu: &str, us: &str) -> String {
    let config = Config::parse(&format!(
        r#"
        [server]
        listen = "127.0.0.1:0"
        development = true
        [journal]
        signing_seed_env = "UNUSED"
        key_id = "tower-journal"
        [governance]
        lifecycle_approval = false
        [[sources]]
        id = "eu-support"
        url = "{eu}"
        token_env = "UNUSED"
        business_unit = "support"
        [[sources]]
        id = "us-payments"
        url = "{us}"
        token_env = "UNUSED"
        business_unit = "payments"
        [[api_keys]]
        key_sha256 = "{ciso}"
        principal_id = "ciso"
        roles = ["viewer", "risk"]
        [[api_keys]]
        key_sha256 = "{eu_risk}"
        principal_id = "eu-risk"
        roles = ["risk", "operator"]
        sources = ["eu-support"]
        [[api_keys]]
        key_sha256 = "{payments}"
        principal_id = "payments-viewer"
        roles = ["viewer"]
        business_units = ["payments"]
        "#,
        ciso = hash_api_key("ciso"),
        eu_risk = hash_api_key("eu-risk"),
        payments = hash_api_key("payments"),
    ))
    .unwrap();
    let sources = config
        .sources
        .iter()
        .map(|s| Arc::new(Source::with_tokens(s.clone(), "reader-key".into(), None)))
        .collect::<Vec<_>>();
    let tower = Arc::new(
        Tower::assemble(
            config,
            sources.clone(),
            Arc::new(MemoryStore::new()),
            MemoryLog::new(),
            AuditSigner::from_seed("tower-journal", [4; 32]),
            None,
        )
        .unwrap(),
    );
    for source in &sources {
        let (mut keys, mut anchor, mut refreshed) = (None, None, None);
        assert!(collector::sync(source, &tower.fleet, &mut keys, &mut anchor, &mut refreshed).await);
    }
    towerd::finding_ledger::sweep(&tower).await.unwrap();
    let app = api::router(tower);
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });
    format!("http://{addr}")
}

fn keys(body: &Value, list: &str, field: &str) -> Vec<String> {
    let mut out: Vec<String> = body[list]
        .as_array()
        .unwrap_or_else(|| panic!("no {list} in {body}"))
        .iter()
        .map(|v| v[field].as_str().unwrap().to_owned())
        .collect();
    out.sort();
    out.dedup();
    out
}

/// Every agent key `key` sees, read one row a page.
async fn paged_agents(base: &str, key: &str) -> Vec<String> {
    let (mut out, mut cursor) = (Vec::new(), String::new());
    for _ in 0..10 {
        let path = format!("/api/agents?limit=1{cursor}");
        let (status, page) = call(base, "GET", &path, key, None).await;
        assert_eq!(status, 200, "{page}");
        assert!(page["agents"].as_array().unwrap().len() <= 1);
        out.extend(keys(&page, "agents", "key"));
        match page["next_cursor"].as_str() {
            Some(c) => cursor = format!("&cursor={c}"),
            None => return out,
        }
    }
    panic!("paging did not end");
}

const SUPPORT: &str = "tenant_acme_prod/agt_support";
const BILLING: &str = "tenant_acme_prod/agt_billing";
const SHARED: &str = "tenant_acme_prod/agt_shared";

#[tokio::test]
async fn a_limited_caller_sees_and_acts_on_its_sources_only() {
    let eu = runtime(&[admitted("r1", "agt_support"), admitted("r2", "agt_shared")]).await;
    let us = runtime(&[admitted("r3", "agt_billing"), admitted("r4", "agt_shared")]).await;
    let base = tower(&eu, &us).await;

    // The organisation sees everything.
    let (_, all) = call(&base, "GET", "/api/agents", "ciso", None).await;
    assert_eq!(keys(&all, "agents", "key"), [BILLING, SHARED, SUPPORT]);
    let (_, me) = call(&base, "GET", "/api/me", "ciso", None).await;
    assert_eq!((&me["scope"], &me["visible_sources"]), (&Value::Null, &Value::Null));

    // Limited by source id: its own agent only. The shared agent's counts include the
    // other tenant's runs, so it is hidden.
    let (_, me) = call(&base, "GET", "/api/me", "eu-risk", None).await;
    assert_eq!(me["visible_sources"], json!(["eu-support"]));
    let (_, agents) = call(&base, "GET", "/api/agents", "eu-risk", None).await;
    assert_eq!(keys(&agents, "agents", "key"), [SUPPORT]);
    let (_, runs) = call(&base, "GET", "/api/runs", "eu-risk", None).await;
    assert_eq!(keys(&runs, "runs", "source"), ["eu-support"]);
    assert_eq!(keys(&runs, "runs", "run_id"), ["r1", "r2"]);
    let (_, sources) = call(&base, "GET", "/api/sources", "eu-risk", None).await;
    assert_eq!(keys(&sources, "sources", "id"), ["eu-support"]);
    let (_, changes) = call(&base, "GET", "/api/changes", "eu-risk", None).await;
    assert!(
        changes["changes"]
            .as_array()
            .unwrap()
            .iter()
            .all(|c| c["source"] == "eu-support"),
        "{changes}"
    );
    let (_, posture) = call(&base, "GET", "/api/posture", "eu-risk", None).await;
    assert_eq!(posture["agents"]["total"], 1, "{posture}");
    assert_eq!(keys(&posture, "sources", "id"), ["eu-support"]);
    let (_, findings) = call(&base, "GET", "/api/findings?include_waived=true", "eu-risk", None).await;
    for f in findings["findings"].as_array().unwrap() {
        assert!(
            f["agent"] == SUPPORT || (f["agent"].is_null() && f["source"] == "eu-support"),
            "{f}"
        );
    }
    let (_, inbox) = call(&base, "GET", "/api/inbox", "eu-risk", None).await;
    assert_eq!(keys(&inbox, "sources", "source"), ["eu-support"]);

    // Limited by business unit.
    let (_, agents) = call(&base, "GET", "/api/agents", "payments", None).await;
    assert_eq!(keys(&agents, "agents", "key"), [BILLING]);

    // Paging filters by scope too: one row a page, and nothing outside the scope.
    assert_eq!(paged_agents(&base, "ciso").await, [BILLING, SHARED, SUPPORT]);
    assert_eq!(paged_agents(&base, "eu-risk").await, [SUPPORT]);
    assert_eq!(paged_agents(&base, "payments").await, [BILLING]);

    // Targets outside the scope answer as if they did not exist.
    let shared = format!("/api/agents/{}", SHARED.replace('/', "%2F"));
    assert_eq!(call(&base, "GET", &shared, "eu-risk", None).await.0, 404);
    assert_eq!(call(&base, "GET", &shared, "ciso", None).await.0, 200);
    let declaration = json!({"owner": "maya", "team": "support-ai", "purpose": "Refunds",
        "users_served": "customers", "lifecycle": "production", "risk_tier": "high"});
    let declare = |key: &str| format!("/api/agents/{}/declaration", key.replace('/', "%2F"));
    let (status, _) = call(&base, "PUT", &declare(BILLING), "eu-risk", Some(declaration.clone())).await;
    assert_eq!(status, 404);
    let (status, body) = call(&base, "PUT", &declare(SUPPORT), "eu-risk", Some(declaration)).await;
    assert_eq!(status, 200, "{body}");
    let review = json!({"decision": "approved", "notes": "ok", "digest": "x"});
    let path = format!("/api/agents/{}/review", BILLING.replace('/', "%2F"));
    assert_eq!(call(&base, "POST", &path, "eu-risk", Some(review)).await.0, 404);
    let (status, _) = call(&base, "GET", "/api/runs/us-payments/r3/evidence", "eu-risk", None).await;
    assert_eq!(status, 404);
    let resolve = json!({"resolution": "handled", "reason": "done"});
    let path = "/api/inbox/us-payments/esc_1/resolve";
    assert_eq!(call(&base, "POST", path, "eu-risk", Some(resolve)).await.0, 404);
    let (_, everything) = call(&base, "GET", "/api/findings", "ciso", None).await;
    let finding_of = |agent: &str| {
        everything["findings"]
            .as_array()
            .unwrap()
            .iter()
            .find(|f| f["agent"] == agent)
            .unwrap_or_else(|| panic!("no finding for {agent}: {everything}"))["id"]
            .clone()
    };
    let assign = |id: Value| json!({"id": id, "owner": "x"});
    let (status, _) = call(
        &base,
        "POST",
        "/api/findings/assign",
        "eu-risk",
        Some(assign(finding_of(BILLING))),
    )
    .await;
    assert_eq!(status, 404);
    let (status, body) = call(
        &base,
        "POST",
        "/api/findings/assign",
        "eu-risk",
        Some(assign(finding_of(SUPPORT))),
    )
    .await;
    assert_eq!(status, 200, "{body}");
    assert!(!findings["findings"].as_array().unwrap().is_empty(), "{findings}");

    // Organisation-wide views are refused; the organisation still reads them.
    for (method, path) in [
        ("GET", "/api/journal"),
        ("GET", "/api/dashboard"),
        ("GET", "/api/guardrails"),
        ("GET", "/api/inventory"),
        ("GET", "/api/spend"),
        ("GET", "/api/revocations"),
        ("POST", "/api/ask"),
        ("POST", "/api/fleet/revoke"),
    ] {
        let (status, body) = call(&base, method, path, "eu-risk", Some(json!({}))).await;
        assert_eq!(status, 403, "{method} {path}: {body}");
    }
    assert_eq!(call(&base, "GET", "/api/journal", "ciso", None).await.0, 200);
    assert_eq!(call(&base, "GET", "/api/journal/keys", "eu-risk", None).await.0, 200);
}

#[test]
fn an_admin_cannot_be_limited_to_sources() {
    let parse = |key: &str| {
        Config::parse(&format!(
            "[server]\nlisten = \"127.0.0.1:0\"\n[journal]\nsigning_seed_env = \"UNUSED\"\nkey_id = \"j\"\n\
             [[api_keys]]\nkey_sha256 = \"{}\"\nprincipal_id = \"p\"\n{key}",
            hash_api_key("k")
        ))
    };
    assert!(parse("roles = [\"admin\"]\nsources = [\"eu\"]").is_err());
    assert!(parse("roles = [\"risk\"]\nsources = [\"\"]").is_err());
    assert!(parse("roles = [\"risk\"]\nbusiness_units = [\"payments\"]").is_ok());
}
