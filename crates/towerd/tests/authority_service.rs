//! Tower as the authority and constraints services: the runtime's own provider
//! clients call Tower, and the kernel decides on what Tower answers exactly as the
//! gateway composes it.

use std::sync::Arc;
use std::time::Duration;

use contextos_adapters::{Credential, RemoteAuthority, RemoteConstraints, RemoteFacts, TransportPolicy};
use contextos_audit::AuditSigner;
use contextos_gateway::{AuthorityFacts, AuthorityProvider, ConstraintProvider, RunAdmission};
use contextos_kernel::authorization::{digest_action_binding, evaluate_authorization};
use contextos_store::{MemoryLog, MemoryStore};
use contextosd::auth::hash_api_key;
use serde_json::{Value, json};
use towerd::{Config, Tower, api};

const TD: &str = "acme.example";
const TENANT: &str = "tenant_acme";

fn reference(kind: &str) -> Value {
    json!({"artifact_type": kind, "artifact_id": format!("{kind}_1"), "version": "1",
        "sha256": format!("sha256:{}", "ab".repeat(32))})
}

fn principal(id: &str) -> Value {
    json!({"principal_id": id, "principal_type": "workload", "trust_domain": TD, "tenant_id": TENANT})
}

fn controls() -> Vec<Value> {
    vec![json!({"control_id": "network.mediated", "control_version": "1"})]
}

/// A run as the gateway admitted it; `lineage` for a delegated run.
fn admission(run_id: &str, actor: &str, lineage: Option<Value>) -> RunAdmission {
    serde_json::from_value(json!({"tenant_id": TENANT, "run_id": run_id, "trace_id": "trace_1",
        "contract": {}, "contract_id": "ctr_1", "required_controls": controls(), "actor": principal(actor),
        "policy_refs": [reference("policy_bundle")], "policy_outcomes": [], "profile_refs": [reference("profile")],
        "release_refs": [reference("release")], "surfaced_capabilities": [], "evidence": {},
        "operation_ledger_id": "ops", "budget_ledger_id": "budget", "executor_generation": 1,
        "deadline": "2099-01-01T00:00:00Z", "gateway_observer": principal("contextosd"), "lineage": lineage}))
    .unwrap()
}

fn binding(run: &RunAdmission, capability: &str, amount: u64) -> Value {
    json!({"binding_version": "contextos.action_binding.v1", "contract_id": "ctr_1", "run_id": run.run_id,
        "tenant_id": TENANT, "operation_id": format!("op_{amount}"), "proposal_id": format!("op_{amount}"),
        "actor": run.actor, "authority_refs": [], "purpose_id": "support.refund", "capability_id": capability,
        "capability_version": "1", "arguments": {"order_id": "ord_1", "amount_minor": amount},
        "resource_ids": ["order:ord_1"], "destination_ids": [], "evidence_refs": [],
        "policy_refs": run.binding_policy_refs(), "profile_refs": run.profile_refs, "release_refs": run.release_refs,
        "action_risk": {"effect": "external_state", "authority": "service", "reversibility": "compensatable",
            "interaction": "api", "data_scope": "CONFIDENTIAL"},
        "amount": {"minor_units": amount, "currency": "EUR"}})
}

fn now() -> String {
    let micros = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_micros();
    contextos_contract::validation::format_unix_micros(i64::try_from(micros).unwrap())
}

async fn tower() -> String {
    let mut keys = String::new();
    for (p, role) in [("ciso", "viewer"), ("oncall", "operator")] {
        use std::fmt::Write as _;
        let _ = writeln!(
            keys,
            "[[api_keys]]\nkey_sha256 = \"{}\"\nprincipal_id = \"{p}\"\nroles = [\"viewer\", \"{role}\"]",
            hash_api_key(p)
        );
    }
    let config = Config::parse(&format!(
        r#"
        [server]
        listen = "127.0.0.1:0"
        development = true
        [journal]
        signing_seed_env = "UNUSED"
        key_id = "tower-journal"
        {keys}
        [authority_service]
        trust_domain = "{TD}"
        issuer = "svc_tower_authority"
        observer = "svc_tower_authority"
        trusted_observers = [
          {{ principal_id = "svc_tower_authority", trust_domain = "{TD}" }},
          {{ principal_id = "svc_tower_controls", trust_domain = "{TD}" }},
          {{ principal_id = "contextosd", trust_domain = "{TD}" }},
        ]
        [[authority_service.gateways]]
        source = "eu-support"
        key_sha256 = "{eu}"
        [[authority_service.rules]]
        id = "refunds"
        principals = ["agt_support*"]
        purposes = ["support.refund"]
        capabilities = ["adp_payments.*"]
        resources = ["order:*"]
        classifications = ["INTERNAL", "CONFIDENTIAL"]
        amount_ceilings = [{{ minor_units = 50000, currency = "EUR" }}]
        delegation_depth = 1
        [constraints_service]
        trust_domain = "{TD}"
        observer = "svc_tower_controls"
        [[constraints_service.gateways]]
        source = "eu-support"
        key_sha256 = "{eu}"
        [[constraints_service.controls]]
        control_id = "network.mediated"
        control_version = "1"
        evidence = "https://wiki.acme.example/controls/egress"
        "#,
        eu = hash_api_key("eu-gateway"),
    ))
    .unwrap();
    let tower = Arc::new(
        Tower::assemble(
            config,
            vec![],
            Arc::new(MemoryStore::new()),
            MemoryLog::new(),
            AuditSigner::from_seed("tower-journal", [4; 32]),
            None,
        )
        .unwrap(),
    );
    let app = api::router(tower);
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });
    format!("http://{addr}")
}

/// The runtime's provider clients, as `[providers.authority]` and
/// `[providers.constraints]` build them.
fn clients(base: &str, key: &str) -> (RemoteAuthority, RemoteConstraints) {
    let policy = TransportPolicy {
        allow_loopback_http: true,
        ..TransportPolicy::default()
    };
    let remote = |path: &str| {
        Arc::new(
            RemoteFacts::new(
                &format!("{base}{path}"),
                Some(Credential::bearer(key)),
                policy.clone(),
                Duration::from_secs(5),
            )
            .unwrap(),
        )
    };
    (
        RemoteAuthority(remote("/authority-service/v1")),
        RemoteConstraints(remote("/constraints-service/v1")),
    )
}

/// The kernel's decision on Tower's facts, composed as the gateway composes it.
fn decide(
    run: &RunAdmission,
    binding: &Value,
    facts: &AuthorityFacts,
    observations: Vec<Value>,
) -> (String, Vec<String>) {
    let mut binding = binding.clone();
    binding["authority_refs"] = Value::Array(facts.grants.iter().map(|g| g["verification_ref"].clone()).collect());
    let now = now();
    // The gateway attests the run links of a delegated run (it created them).
    let links: Vec<Value> = run.lineage.iter().flat_map(|l| {
        l.links.iter().map(|link| json!({"parent_run_id": link.parent_run_id, "child_run_id": link.child_run_id,
            "root_run_id": l.root_run_id, "tenant_id": TENANT, "subject": link.subject, "observer": run.gateway_observer,
            "verification_status": "verified", "verification_ref": reference("run_link"),
            "observed_at": now, "valid_until": "2099-01-01T00:00:00Z"}))
    }).collect();
    let policy = json!({"category": "business", "priority": 1, "verdict": "allow", "rule_id": "refunds",
        "bundle_ref": reference("policy_bundle"), "obligations": []});
    let outcome = evaluate_authorization(&json!({"decision_id": "authz_1",
        "authority": {"binding": binding, "authenticated": facts.authenticated, "leaf_grant_ref": facts.leaf_grant_ref,
            "grants": facts.grants, "observations": facts.observations, "run_links": links, "evaluation_time": now},
        "policy_outcomes": [policy], "approval": null, "required_constraints": run.required_controls,
        "constraint_observations": observations}));
    (outcome.verdict, outcome.decision.reason_codes)
}

async fn ask(
    (authority, constraints): &(RemoteAuthority, RemoteConstraints),
    run: &RunAdmission,
    capability: &str,
    amount: u64,
) -> Result<(String, Vec<String>), String> {
    let binding = binding(run, capability, amount);
    let facts = authority.authority(run, &binding).await.map_err(|e| e.to_string())?;
    let mut bound = binding.clone();
    bound["authority_refs"] = Value::Array(facts.grants.iter().map(|g| g["verification_ref"].clone()).collect());
    let digest = digest_action_binding(&bound).unwrap();
    let observations = constraints
        .observations(run, &run.required_controls, &digest)
        .await
        .map_err(|e| e.to_string())?;
    Ok(decide(run, &binding, &facts, observations))
}

async fn call(base: &str, method: reqwest::Method, path: &str, key: &str, body: Option<Value>) -> (u16, Value) {
    let mut request = reqwest::Client::new()
        .request(method, format!("{base}{path}"))
        .bearer_auth(key);
    if let Some(body) = body {
        request = request.json(&body);
    }
    let response = request.send().await.unwrap();
    (response.status().as_u16(), response.json().await.unwrap_or(Value::Null))
}

async fn journal_kinds(base: &str) -> Vec<String> {
    let (_, journal) = call(base, reqwest::Method::GET, "/api/journal", "ciso", None).await;
    journal["entries"]
        .as_array()
        .unwrap()
        .iter()
        .map(|e| e["kind"].as_str().unwrap().to_owned())
        .collect()
}

#[tokio::test]
async fn tower_grants_what_its_rules_cover_and_the_kernel_accepts_it() {
    let base = tower().await;
    let runtime = clients(&base, "eu-gateway");
    let run = admission("run_1", "agt_support_eu", None);

    assert_eq!(
        ask(&runtime, &run, "adp_payments.issue_refund", 12_000).await.unwrap(),
        ("allow".to_owned(), vec![])
    );
    // The same kind of action in the same run uses the same grant.
    assert_eq!(
        ask(&runtime, &run, "adp_payments.issue_refund", 9_000).await.unwrap().0,
        "allow"
    );

    // Nothing the rules do not cover: another capability, too much, another actor.
    let refused = ask(&runtime, &run, "crm.delete_customer", 1).await.unwrap_err();
    assert!(refused.contains("status 403: not_granted"), "{refused}");
    assert!(ask(&runtime, &run, "adp_payments.issue_refund", 60_000).await.is_err());
    let stranger = admission("run_2", "agt_marketing", None);
    assert!(ask(&runtime, &stranger, "adp_payments.issue_refund", 1).await.is_err());
    // Only a runtime's own key.
    let forged = clients(&base, "not-the-runtime");
    assert!(
        ask(&forged, &run, "adp_payments.issue_refund", 1)
            .await
            .unwrap_err()
            .contains("401")
    );

    let kinds = journal_kinds(&base).await;
    assert_eq!(
        kinds.iter().filter(|k| *k == "authority_granted").count(),
        1,
        "{kinds:?}"
    );
    assert_eq!(
        kinds.iter().filter(|k| *k == "authority_refused").count(),
        3,
        "{kinds:?}"
    );
}

#[tokio::test]
async fn an_unknown_control_is_attested_as_not_enforced() {
    let base = tower().await;
    let runtime = clients(&base, "eu-gateway");
    let mut run = admission("run_1", "agt_support_eu", None);
    run.required_controls
        .push(json!({"control_id": "data.flow_policy", "control_version": "1"}));
    let (verdict, reasons) = ask(&runtime, &run, "adp_payments.issue_refund", 100).await.unwrap();
    assert_eq!(verdict, "deny");
    assert!(
        reasons.contains(&"required_constraint_failed".to_owned()),
        "{reasons:?}"
    );
    assert!(journal_kinds(&base).await.contains(&"constraint_denied".to_owned()));
}

#[tokio::test]
async fn a_revoked_grant_stops_every_later_action_under_it() {
    let base = tower().await;
    let runtime = clients(&base, "eu-gateway");
    let run = admission("run_1", "agt_support_eu", None);
    assert_eq!(
        ask(&runtime, &run, "adp_payments.issue_refund", 100).await.unwrap().0,
        "allow"
    );

    let (status, listed) = call(&base, reqwest::Method::GET, "/api/authority-grants", "ciso", None).await;
    assert_eq!(status, 200, "{listed}");
    let grant = &listed["grants"][0];
    assert_eq!(
        (grant["subject"].as_str(), grant["rule"].as_str()),
        (Some("agt_support_eu"), Some("refunds"))
    );
    let path = format!("/api/authority-grants/{}/revoke", grant["id"].as_str().unwrap());
    let reason = Some(json!({"reason": "the agent was compromised"}));
    let (status, _) = call(&base, reqwest::Method::POST, &path, "ciso", reason.clone()).await;
    assert_eq!(status, 403, "revoking needs an operator");
    let (status, revoked) = call(&base, reqwest::Method::POST, &path, "oncall", reason.clone()).await;
    assert_eq!(status, 200, "{revoked}");
    assert_eq!(revoked["grant"]["revoked"]["by"], "oncall");
    assert_eq!(call(&base, reqwest::Method::POST, &path, "oncall", reason).await.0, 409);

    let (verdict, reasons) = ask(&runtime, &run, "adp_payments.issue_refund", 100).await.unwrap();
    assert_eq!((verdict.as_str(), reasons), ("deny", vec!["grant_revoked".to_owned()]));
    let (_, active) = call(
        &base,
        reqwest::Method::GET,
        "/api/authority-grants?status=active",
        "ciso",
        None,
    )
    .await;
    assert_eq!(active["grants"], json!([]));
    assert!(
        journal_kinds(&base)
            .await
            .contains(&"authority_grant_revoked".to_owned())
    );
}

#[tokio::test]
async fn a_delegated_run_carries_its_root_actors_grant_narrowed_to_it() {
    let base = tower().await;
    let runtime = clients(&base, "eu-gateway");
    let lineage = |child: &str, parent: &str, actor: &str, above: Vec<Value>| {
        let mut links = vec![json!({"child_run_id": child, "parent_run_id": parent, "subject": principal(actor)})];
        links.extend(above);
        json!({"delegation_id": format!("dlg_{child}"), "root_run_id": "run_root", "parent_run_id": parent,
            "effect_policy": "isolate_until_accepted", "links": links})
    };
    let child = admission(
        "run_child",
        "agt_support_refunds",
        Some(lineage("run_child", "run_root", "agt_support_refunds", vec![])),
    );
    let early = ask(&runtime, &child, "adp_payments.issue_refund", 100)
        .await
        .unwrap_err();
    assert!(early.contains("not_granted"), "the root run is not known yet: {early}");

    let root = admission("run_root", "agt_support_eu", None);
    assert_eq!(ask(&runtime, &root, "adp_payments.lookup", 1).await.unwrap().0, "allow");
    assert_eq!(
        ask(&runtime, &child, "adp_payments.issue_refund", 100).await.unwrap(),
        ("allow".to_owned(), vec![])
    );
    // Two levels down is beyond the rule's delegation depth.
    let above = vec![
        json!({"child_run_id": "run_child", "parent_run_id": "run_root", "subject": principal("agt_support_refunds")}),
    ];
    let grandchild = admission(
        "run_grand",
        "agt_support_x",
        Some(lineage("run_grand", "run_child", "agt_support_x", above)),
    );
    let deep = ask(&runtime, &grandchild, "adp_payments.issue_refund", 100)
        .await
        .unwrap_err();
    assert!(deep.contains("not_granted"), "{deep}");
}
