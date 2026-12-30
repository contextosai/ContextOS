//! Investigating a case over the HTTP API with a scripted model: the report is checked
//! against what Tower knows, every use is journalled, and nothing is changed.

mod harness;

use std::sync::Arc;

use harness::{SOURCE, call, runtime, runtime_revoked, tower_with_model};
use serde_json::{Value, json};
use towerd::intel::Scripted;

const AT: &str = "2026-12-30T10:00:00.000000Z";
const REFUND: &str = "adp_payments.issue_refund";

fn entries() -> Vec<(&'static str, Value, &'static str)> {
    let admit = |run: &str, agent: &str| {
        json!({"run_id": run, "trace_id": format!("trace_{run}"), "agent_id": agent, "pack_ref": "ctxpack.support@5.2.0",
            "intent": "support.refund", "profiles": ["contextos.core"], "required_controls": [],
            "release_refs": [], "surfaced_capabilities": [REFUND], "admitted_by": "svc_orchestrator"})
    };
    vec![
        ("run_admitted", admit("r1", "agt_support"), AT),
        (
            "operation_claim",
            json!({"run_id": "r1", "operation_id": "refund:1", "attempt_id": "att_1", "capability_id": REFUND}),
            AT,
        ),
        (
            "effect_observation",
            json!({"run_id": "r1", "operation_id": "refund:1", "attempt_id": "att_1", "outcome": "unknown", "finality": "provisional"}),
            AT,
        ),
        ("run_admitted", admit("r2", "agt_lookup"), AT),
    ]
}

fn report() -> Value {
    json!({
        "summary": "A refund has no known outcome.",
        "timeline": [{"at": AT, "what": "The refund was sent.", "evidence": ["run:eu-support/r1"]}],
        "causes": [{"cause": "The provider did not answer", "likelihood": "likely",
            "for": [{"what": "The outcome is unknown.", "evidence": ["run:eu-support/r1", "run:eu-support/r404"]}], "against": []}],
        "unknown": ["Whether the customer was paid."],
        "containment": [
            {"kind": "capability", "target": REFUND, "why": "Stops every refund."},
            {"kind": "agent", "target": "tenant_acme_prod/agt_support", "why": "Stops this agent."},
        ],
        "next_checks": ["Ask the provider."],
    })
}

async fn open_case(base: &str) -> String {
    let open = json!({"title": "Refund stuck", "severity": "high",
        "links": [{"kind": "run", "ref": "r1", "source": SOURCE}]});
    let (status, case) = call(base, "POST", "/api/cases", "oncall-a", Some(open)).await;
    assert_eq!(status, 201, "{case}");
    format!("/api/cases/{}", case["id"].as_str().unwrap())
}

#[tokio::test]
async fn a_case_is_investigated_and_nothing_is_switched_off() {
    let rt = runtime(&entries()).await;
    let model = Arc::new(Scripted::new(vec![
        Scripted::tool(
            "search_runs",
            json!({"agent": "agt_support", "status": null, "capability": null, "refused_only": false, "limit": 10}),
        ),
        Scripted::tool("get_run", json!({"source": SOURCE, "run_id": "r1"})),
        Scripted::tool("get_run", json!({"source": "elsewhere", "run_id": "r1"})),
        Scripted::tool("conclude", report()),
    ]));
    let (base, _) = tower_with_model(&rt, "", Some(model.clone())).await;
    let case = open_case(&base).await;
    let path = format!("{case}/investigate");
    assert_eq!(call(&base, "POST", &path, "viewer", None).await.0, 403);

    let (_, before) = call(&base, "GET", &case, "viewer", None).await;
    let (status, out) = call(&base, "POST", &path, "oncall-a", None).await;
    assert_eq!(status, 200, "{out}");
    let i = &out["investigation"];
    let evidence = &i["causes"][0]["for"][0]["evidence"];
    assert_eq!(
        (&evidence[0]["exists"], &evidence[1]["exists"]),
        (&json!(true), &json!(false)),
        "{out}"
    );
    // The narrowest first, by the id a runtime matches, with what else it stops.
    let off = &i["containment"];
    assert_eq!(
        (&off[0]["target"], &off[0]["impact"]["agents"]),
        (&json!("agt_support"), &json!(1)),
        "{out}"
    );
    assert_eq!(
        (&off[1]["target"], &off[1]["impact"]["agents"]),
        (&json!(REFUND), &json!(2)),
        "{out}"
    );
    assert_eq!(off[1]["impact"]["agents_using_it"], 1, "{out}");
    assert_eq!(out["unverified_sources"], json!([]));
    {
        let requests = model.requests.lock().unwrap();
        assert!(
            requests[0]["messages"][0]["content"]
                .as_str()
                .unwrap()
                .contains("Refund stuck")
        );
        let answered = requests[3]["messages"][6]["content"][0]["content"]
            .as_str()
            .unwrap()
            .to_owned();
        assert!(answered.contains("not available"), "{answered}");
    }

    // The case and the runtimes are as they were; the use is in the journal.
    assert_eq!(call(&base, "GET", &case, "viewer", None).await.1, before);
    assert_eq!(runtime_revoked(&rt).await, Vec::<Value>::new());
    let (_, journal) = call(&base, "GET", "/api/journal", "viewer", None).await;
    let kinds = journal["entries"].as_array().unwrap();
    let used = kinds.iter().find(|e| e["kind"] == "intelligence_used").unwrap();
    assert_eq!(
        (&used["payload"]["job"], &used["payload"]["by"]),
        (&json!("investigate_case"), &json!("oncall-a"))
    );
    let read = kinds.iter().filter(|e| e["kind"] == "evidence_accessed").count();
    assert_eq!(
        read, 1,
        "reading a run's evidence is journalled; a source Tower does not have is not read"
    );
}

#[tokio::test]
async fn a_closed_case_or_no_model_is_refused() {
    let rt = runtime(&entries()).await;
    let (base, _) = tower_with_model(&rt, "", None).await;
    let case = open_case(&base).await;
    let path = format!("{case}/investigate");
    assert_eq!(call(&base, "POST", &path, "oncall-a", None).await.0, 501);
    let close = json!({"status": "closed", "reason": "duplicate"});
    assert_eq!(
        call(&base, "POST", &format!("{case}/status"), "oncall-a", Some(close))
            .await
            .0,
        200
    );
    assert_eq!(call(&base, "POST", &path, "oncall-a", None).await.0, 409);
    assert_eq!(
        call(&base, "POST", "/api/cases/none/investigate", "oncall-a", None)
            .await
            .0,
        404
    );
}

#[tokio::test]
async fn an_anomaly_brief_names_what_a_runtime_can_switch_off() {
    let rt = runtime(&entries()).await;
    let option = |action: &str, target: &str| json!({"action": action, "target": target, "why": "?"});
    let model = Arc::new(Scripted::new(vec![Scripted::text(
        &json!({"what_happened": "?", "likely_causes": [], "blast_radius": "?", "confidence": "low",
            "options": [option("watch", "it"), option("revoke_agent", "tenant_acme_prod/agt_support"),
                option("revoke_capability", REFUND), option("revoke_agent", "agt_ghost")]})
        .to_string(),
    )]));
    let (base, _) = tower_with_model(&rt, "", Some(model)).await;
    let anomaly = json!({"agent": "tenant_acme_prod/agt_support", "metric": "unknown"});
    let (status, out) = call(&base, "POST", "/api/anomalies/brief", "oncall-a", Some(anomaly)).await;
    assert_eq!(status, 200, "{out}");
    // Tower's key would be revoked without an error and stop nothing.
    let options = &out["brief"]["options"];
    assert_eq!(options[0].get("exists"), None);
    assert_eq!(
        (&options[1]["target"], &options[1]["exists"]),
        (&json!("agt_support"), &json!(true))
    );
    assert_eq!(
        (&options[2]["target"], &options[2]["exists"]),
        (&json!(REFUND), &json!(true))
    );
    assert_eq!(options[3]["exists"], false);
}
