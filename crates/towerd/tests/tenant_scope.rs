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

    // Organisation-wide views are refused, saying why; the organisation still reads them.
    for (method, path, why) in [
        ("GET", "/api/journal", "journal"),
        ("GET", "/api/guardrails", "policy"),
        ("GET", "/api/approvals", "approver"),
        ("GET", "/api/users", "administered"),
        ("GET", "/api/revocations/pending", "every runtime"),
        ("GET", "/api/endpoints", "devices"),
        ("POST", "/api/fleet/revoke", "kill switch"),
    ] {
        let (status, body) = call(&base, method, path, "eu-risk", Some(json!({}))).await;
        assert_eq!(status, 403, "{method} {path}: {body}");
        assert!(body.to_string().contains(why), "{method} {path}: {body}");
    }
    assert_eq!(call(&base, "GET", "/api/journal", "ciso", None).await.0, 200);
    assert_eq!(call(&base, "GET", "/api/journal/keys", "eu-risk", None).await.0, 200);
}

fn esc(key: &str) -> String {
    key.replace('/', "%2F")
}

/// Every item of `list` in `body` passes `ok`, and there is at least one.
fn all(body: &Value, list: &str, ok: impl Fn(&Value) -> bool) {
    let items = body[list].as_array().unwrap_or_else(|| panic!("no {list} in {body}"));
    assert!(!items.is_empty(), "no {list} in {body}");
    assert!(items.iter().all(ok), "{list}: {body}");
}

#[tokio::test]
async fn the_remaining_views_are_limited_to_the_callers_sources() {
    let eu = runtime(&[admitted("r1", "agt_support"), admitted("r2", "agt_shared")]).await;
    let us = runtime(&[admitted("r3", "agt_billing"), admitted("r4", "agt_shared")]).await;
    let base = tower(&eu, &us).await;
    let get = |path: &'static str| {
        let base = base.clone();
        async move {
            let (status, body) = call(&base, "GET", path, "eu-risk", None).await;
            assert_eq!(status, 200, "{path}: {body}");
            body
        }
    };

    let dashboard = get("/api/dashboard").await;
    all(&dashboard["evidence"], "chains", |c| c["source"] == "eu-support");
    assert!(dashboard["approvals_backlog"].is_null(), "{dashboard}");
    let (_, whole) = call(&base, "GET", "/api/dashboard", "ciso", None).await;
    assert_eq!(whole["evidence"]["sources"], 2, "{whole}");
    assert!(whole["approvals_backlog"].is_object());
    get("/api/workload-alerts").await;
    let compliance = get("/api/compliance").await;
    assert_eq!(compliance["scope"]["limited_to"], json!(["eu-support"]), "{compliance}");
    assert_eq!(compliance["scope"]["sources_checked"], 1);
    assert_eq!(
        call(&base, "GET", "/api/compliance?source=us-payments", "eu-risk", None)
            .await
            .0,
        404
    );
    let review = get("/api/access-review").await;
    all(&review, "grants", |g| g["agent"] == SUPPORT);
    let inventory = get("/api/inventory").await;
    all(&inventory, "items", |i| {
        i["sources"].as_array().unwrap().iter().all(|s| s == "eu-support")
    });
    let revocations = get("/api/revocations").await;
    all(&revocations, "sources", |s| s["id"] == "eu-support");
    assert!(revocations["pending_requests"].is_null());
    let spend = get("/api/spend").await;
    assert!(
        spend["rows"].as_array().unwrap().iter().all(|r| r["key"] == SUPPORT),
        "{spend}"
    );
    let spend_of = |key: &str| format!("/api/agents/{}/spend", esc(key));
    assert_eq!(call(&base, "GET", &spend_of(BILLING), "eu-risk", None).await.0, 404);
    assert_eq!(call(&base, "GET", &spend_of(SUPPORT), "eu-risk", None).await.0, 200);
    get("/api/break-glass").await;
    get("/api/lifecycle-requests").await;
    let lifecycle = format!("/api/agents/{}/lifecycle", esc(BILLING));
    let change = json!({"to": "suspended", "reason": "a long enough reason"});
    assert_eq!(call(&base, "POST", &lifecycle, "eu-risk", Some(change)).await.0, 404);
    // Tower's analyst is reachable (here without a model configured), not refused.
    let (status, _) = call(&base, "POST", "/api/ask", "eu-risk", Some(json!({"question": "why?"}))).await;
    assert_eq!(status, 501);

    // Waivers: requested, listed and decided inside the scope only.
    let waiver =
        |agent: &str| json!({"rule": "undeclared_agent", "agent": agent, "reason": "pilot ends in March", "days": 30});
    assert_eq!(
        call(&base, "POST", "/api/waivers", "eu-risk", Some(waiver(BILLING)))
            .await
            .0,
        404
    );
    assert_eq!(
        call(&base, "POST", "/api/waivers", "eu-risk", Some(waiver(SUPPORT)))
            .await
            .0,
        201
    );
    let (status, billing) = call(&base, "POST", "/api/waivers", "ciso", Some(waiver(BILLING))).await;
    assert_eq!(status, 201, "{billing}");
    let (_, waivers) = call(&base, "GET", "/api/waivers", "eu-risk", None).await;
    all(&waivers, "waivers", |w| w["agent"] == SUPPORT);
    let decide = format!("/api/waivers/{}/decide", billing["id"].as_str().unwrap());
    let decision = json!({"approve": true, "reason": "fine"});
    assert_eq!(call(&base, "POST", &decide, "eu-risk", Some(decision)).await.0, 404);

    // Cases: opened with links inside the scope, and hidden when any link is outside.
    let open = |links: Value| json!({"title": "Refund spike", "severity": "high", "links": links});
    let eu_run = json!([{"kind": "run", "ref": "r1", "source": "eu-support"}]);
    let us_run = json!([{"kind": "run", "ref": "r3", "source": "us-payments"}]);
    assert_eq!(
        call(&base, "POST", "/api/cases", "eu-risk", Some(open(json!([]))))
            .await
            .0,
        422
    );
    assert_eq!(
        call(&base, "POST", "/api/cases", "eu-risk", Some(open(us_run.clone())))
            .await
            .0,
        404
    );
    let (status, mine) = call(&base, "POST", "/api/cases", "eu-risk", Some(open(eu_run))).await;
    assert_eq!(status, 201, "{mine}");
    let (_, theirs) = call(&base, "POST", "/api/cases", "ciso", Some(open(us_run))).await;
    let (_, cases) = call(&base, "GET", "/api/cases", "eu-risk", None).await;
    assert_eq!(keys(&cases, "cases", "id"), [mine["id"].as_str().unwrap()]);
    let theirs = format!("/api/cases/{}", theirs["id"].as_str().unwrap());
    assert_eq!(call(&base, "GET", &theirs, "eu-risk", None).await.0, 404);
    let note = json!({"text": "looking"});
    assert_eq!(
        call(&base, "POST", &format!("{theirs}/notes"), "eu-risk", Some(note))
            .await
            .0,
        404
    );
    let investigate = format!("{theirs}/investigate");
    assert_eq!(call(&base, "POST", &investigate, "eu-risk", None).await.0, 404);
    let (_, all_cases) = call(&base, "GET", "/api/cases", "ciso", None).await;
    assert_eq!(all_cases["cases"].as_array().unwrap().len(), 2);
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

#[tokio::test]
async fn readiness_excludes_other_units_and_shared_agents_in_views_and_exports() {
    let eu = runtime(&[admitted("r1", "agt_support"), admitted("r2", "agt_shared")]).await;
    let us = runtime(&[admitted("r3", "agt_billing"), admitted("r4", "agt_shared")]).await;
    let base = tower(&eu, &us).await;
    for (key, source, hidden) in [
        ("eu-risk", "eu-support", "us-payments"),
        ("payments", "us-payments", "eu-support"),
    ] {
        let (_, list) = call(&base, "GET", "/api/findings", key, None).await;
        for (method, path) in [("GET", "/api/readiness"), ("POST", "/api/readiness/report")] {
            let (status, report) = call(&base, method, path, key, None).await;
            assert_eq!(status, 200, "{report}");
            assert_eq!(report["scope"], "limited");
            assert_eq!(keys(&report, "sources", "id"), [source]);
            assert!(!report.to_string().contains(hidden));
            assert_eq!(report["agents"]["total"], 1);
            assert_eq!(report["findings"]["open"], list["total"]);
            assert!(
                !report["checks"]
                    .as_array()
                    .unwrap()
                    .iter()
                    .any(|r| r["id"] == "delivery")
            );
        }
    }
}
