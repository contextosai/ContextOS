//! Tower as the approval service: a runtime opens a request for one exact action,
//! the eligible people decide it in Tower (tiers, delegation, never the requester),
//! and the runtime's lookup gets material the kernel accepts.

use std::sync::Arc;

use contextos_audit::AuditSigner;
use contextos_kernel::authorization::{digest_action_binding, validate_approval_binding};
use contextos_store::{MemoryLog, MemoryStore};
use contextosd::auth::hash_api_key;
use serde_json::{Value, json};
use towerd::approval_service::{Delegation, Tier, decides_as, reached};
use towerd::{Config, Tower, api};

fn reference(kind: &str) -> Value {
    json!({"artifact_type": kind, "artifact_id": format!("{kind}_1"), "version": "1",
        "sha256": format!("sha256:{}", "ab".repeat(32))})
}

fn binding(capability: &str, amount: u64) -> Value {
    json!({"binding_version": "contextos.action_binding.v1", "contract_id": "ctr_1", "run_id": "run_1",
        "tenant_id": "tenant_acme", "operation_id": format!("op_{amount}"), "proposal_id": format!("op_{amount}"),
        "actor": {"principal_id": "maya", "principal_type": "person", "trust_domain": "acme.example", "tenant_id": "tenant_acme"},
        "authority_refs": [reference("grant")], "purpose_id": "support.refund", "capability_id": capability,
        "capability_version": "1", "arguments": {"order_id": "ord_1", "amount_minor": amount},
        "resource_ids": [], "destination_ids": [], "evidence_refs": [], "policy_refs": [reference("policy")],
        "profile_refs": [reference("profile")], "release_refs": [reference("release")],
        "action_risk": {"effect": "external_state", "authority": "human_approved", "reversibility": "compensatable",
            "interaction": "api", "data_scope": "CONFIDENTIAL"}})
}

fn ask(op: &str, binding: &Value) -> Value {
    json!({"op": op, "run": {"run_id": "run_1", "tenant_id": "tenant_acme", "actor": binding["actor"]},
        "binding": binding, "action_digest": digest_action_binding(binding).unwrap()})
}

async fn tower() -> String {
    let mut keys = String::new();
    for p in ["ana", "ben", "cfo", "dev", "maya", "ciso"] {
        use std::fmt::Write as _;
        let _ = writeln!(
            keys,
            "[[api_keys]]\nkey_sha256 = \"{}\"\nprincipal_id = \"{p}\"\nroles = [\"viewer\"]",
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
        [approval_service]
        trust_domain = "acme.example"
        observer = "svc_tower_approvals"
        trusted_observers = [
          {{ principal_id = "svc_control_plane", trust_domain = "acme.example" }},
          {{ principal_id = "svc_tower_approvals", trust_domain = "acme.example" }},
        ]
        [[approval_service.gateways]]
        source = "eu-support"
        key_sha256 = "{eu}"
        [[approval_service.gateways]]
        source = "us-payments"
        key_sha256 = "{us}"
        [[approval_service.routes]]
        id = "refunds"
        capabilities = ["adp_payments.*"]
        sources = ["eu-support"]
        role = "finance_lead"
        tiers = [{{ approvers = ["ana", "ben", "maya"] }}, {{ after_minutes = 30, approvers = ["cfo"] }}]
        [[approval_service.delegations]]
        from = "ana"
        to = "dev"
        until = "2099-01-01T00:00:00Z"
        "#,
        eu = hash_api_key("eu-gateway"),
        us = hash_api_key("us-gateway"),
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

async fn post(base: &str, path: &str, key: &str, body: &Value) -> (u16, Value) {
    let response = reqwest::Client::new()
        .post(format!("{base}{path}"))
        .bearer_auth(key)
        .json(body)
        .send()
        .await
        .unwrap();
    (response.status().as_u16(), response.json().await.unwrap_or(Value::Null))
}

async fn get(base: &str, path: &str, key: &str) -> Value {
    let response = reqwest::Client::new()
        .get(format!("{base}{path}"))
        .bearer_auth(key)
        .send()
        .await
        .unwrap();
    assert_eq!(response.status(), 200);
    response.json().await.unwrap()
}

const SERVICE: &str = "/approval-service/v1";

/// The kernel's verdict on the material for `binding`, as the runtime evaluates it.
fn kernel(binding: &Value, material: &Value) -> Vec<String> {
    let mut input = material.clone();
    input["binding"] = binding.clone();
    input["redemption_state"] = json!({"approval_request_id": material["request"]["approval_request_id"],
        "revision": 0, "operation_id": null, "action_digest": null});
    input["evaluation_time"] = json!(contextos_contract::validation::format_unix_micros(
        i64::try_from(
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_micros()
        )
        .unwrap()
            + 1_000_000
    ));
    validate_approval_binding(&input).reason_codes
}

#[tokio::test]
async fn people_decide_in_tower_and_the_kernel_accepts_the_material() {
    let base = tower().await;
    let refund = binding("adp_payments.issue_refund", 120_000);

    // Only a runtime's own key, with a binding that matches its digest, on a route.
    assert_eq!(post(&base, SERVICE, "nobody", &ask("request", &refund)).await.0, 401);
    let mut forged = ask("request", &refund);
    forged["binding"]["arguments"]["amount_minor"] = json!(1);
    assert_eq!(post(&base, SERVICE, "eu-gateway", &forged).await.0, 422);
    let (status, body) = post(&base, SERVICE, "eu-gateway", &ask("request", &binding("crm.delete", 1))).await;
    assert_eq!((status, body["error"]["code"].as_str()), (422, Some("unrouted")));
    assert_eq!(
        post(&base, SERVICE, "us-gateway", &ask("request", &refund)).await.0,
        422,
        "no route for us"
    );

    let (status, opened) = post(&base, SERVICE, "eu-gateway", &ask("request", &refund)).await;
    assert_eq!(status, 200, "{opened}");
    let id = opened["approval_request_id"].as_str().unwrap().to_owned();
    let (_, again) = post(&base, SERVICE, "eu-gateway", &ask("request", &refund)).await;
    assert_eq!(
        again["approval_request_id"],
        id.as_str(),
        "a retried request is the same"
    );
    let (_, pending) = post(&base, SERVICE, "eu-gateway", &ask("lookup", &refund)).await;
    assert_eq!(pending, json!({"approval": null}));
    assert_eq!(post(&base, SERVICE, "us-gateway", &ask("lookup", &refund)).await.0, 403);

    // The queue: tier one decides now, tier two later; only deciders see the action.
    let queue = get(&base, "/api/approval-requests", "ana").await;
    let row = &queue["requests"][0];
    assert_eq!(
        (row["id"].as_str(), row["can_decide"].as_bool()),
        (Some(id.as_str()), Some(true))
    );
    assert_eq!(row["arguments"]["amount_minor"], 120_000);
    let later = get(&base, "/api/approval-requests", "cfo").await;
    assert_eq!(later["requests"][0]["can_decide"], false);
    assert!(later["requests"][0].get("arguments").is_none());
    let delegate = get(&base, "/api/approval-requests", "dev").await;
    assert_eq!(delegate["requests"][0]["on_behalf_of"], "ana");

    let decide = |verdict: &str| json!({"decision": verdict, "reason": "checked the order"});
    let path = format!("/api/approval-requests/{id}/decide");
    assert_eq!(
        post(&base, &path, "maya", &decide("approved")).await.0,
        403,
        "the requester never decides"
    );
    assert_eq!(
        post(&base, &path, "cfo", &decide("approved")).await.0,
        403,
        "tier two is not reached"
    );
    assert_eq!(
        post(&base, &path, "ciso", &decide("approved")).await.0,
        403,
        "not an approver"
    );
    let (status, decided) = post(&base, &path, "dev", &decide("approved")).await;
    assert_eq!(status, 200, "{decided}");
    assert_eq!(decided["request"]["decision"]["on_behalf_of"], "ana");
    assert_eq!(
        post(&base, &path, "ben", &decide("denied")).await.0,
        409,
        "first decision wins"
    );

    let (status, found) = post(&base, SERVICE, "eu-gateway", &ask("lookup", &refund)).await;
    assert_eq!(status, 200, "{found}");
    let material = &found["approval"];
    assert_eq!(material["decisions"][0]["approver"]["principal_id"], "dev");
    assert_eq!(kernel(&refund, material), Vec::<String>::new());
    // The material binds this one action: another amount is refused.
    assert!(
        kernel(&binding("adp_payments.issue_refund", 1), material).contains(&"approval_binding_mismatch".to_owned())
    );

    // A denial is material too, and the kernel refuses with approval_denied.
    let second = binding("adp_payments.issue_refund", 99_000);
    let (_, opened) = post(&base, SERVICE, "eu-gateway", &ask("request", &second)).await;
    let path = format!(
        "/api/approval-requests/{}/decide",
        opened["approval_request_id"].as_str().unwrap()
    );
    assert_eq!(post(&base, &path, "ben", &decide("denied")).await.0, 200);
    let (_, found) = post(&base, SERVICE, "eu-gateway", &ask("lookup", &second)).await;
    assert_eq!(kernel(&second, &found["approval"]), ["approval_denied"]);

    let decided = get(&base, "/api/approval-requests?status=decided", "ciso").await;
    assert_eq!(decided["requests"].as_array().unwrap().len(), 2);
    let journal = get(&base, "/api/journal", "ciso").await;
    let kinds: Vec<&str> = journal["entries"]
        .as_array()
        .unwrap()
        .iter()
        .filter_map(|e| e["kind"].as_str())
        .collect();
    assert_eq!(
        kinds
            .into_iter()
            .filter(|k| k.starts_with("approval_"))
            .collect::<Vec<_>>(),
        [
            "approval_requested",
            "approval_decided",
            "approval_requested",
            "approval_decided"
        ]
    );
}

#[test]
fn tiers_open_over_time_and_delegations_end() {
    let tiers = vec![
        Tier {
            after_minutes: 0,
            approvers: vec!["ana".into()],
        },
        Tier {
            after_minutes: 30,
            approvers: vec!["cfo".into()],
        },
    ];
    let minute = 60_000_000;
    assert_eq!(reached(&tiers, 0, 29 * minute), 1);
    assert_eq!(reached(&tiers, 0, 30 * minute), 2);
    let delegations = [Delegation {
        from: "ana".into(),
        to: "dev".into(),
        until: "2026-12-31T00:00:00Z".into(),
    }];
    let decide = |who: &str, requester: &str, now: &str| decides_as(&tiers, 1, &delegations, who, requester, now);
    assert_eq!(decide("dev", "maya", "2026-12-20T00:00:00Z").as_deref(), Some("ana"));
    assert_eq!(
        decide("dev", "maya", "2027-01-02T00:00:00Z"),
        None,
        "the delegation ended"
    );
    assert_eq!(
        decide("dev", "ana", "2026-12-20T00:00:00Z"),
        None,
        "never for the delegator's own run"
    );
    assert_eq!(decide("ana", "ana", "2026-12-20T00:00:00Z"), None);
    assert_eq!(decide("cfo", "maya", "2026-12-20T00:00:00Z"), None);
}

#[test]
fn approval_service_configuration_is_checked() {
    let parse = |routes: &str| {
        Config::parse(&format!(
            "[server]\nlisten = \"127.0.0.1:0\"\n[journal]\nsigning_seed_env = \"U\"\nkey_id = \"j\"\n\
             [approval_service]\ntrust_domain = \"acme\"\nobserver = \"svc\"\n\
             trusted_observers = [{{ principal_id = \"svc\", trust_domain = \"acme\" }}]\n\
             [[approval_service.gateways]]\nsource = \"eu\"\nkey_sha256 = \"{}\"\n{routes}",
            hash_api_key("k")
        ))
    };
    let route = |extra: &str| format!("[[approval_service.routes]]\nid = \"r\"\nrole = \"lead\"\n{extra}");
    let observed_by = |observer: &str| {
        Config::parse(&format!(
            "[server]\nlisten = \"127.0.0.1:0\"\n[journal]\nsigning_seed_env = \"U\"\nkey_id = \"j\"\n\
             [approval_service]\ntrust_domain = \"acme\"\nobserver = \"{observer}\"\n\
             trusted_observers = [{{ principal_id = \"svc\", trust_domain = \"acme\" }}]\n\
             [[approval_service.gateways]]\nsource = \"eu\"\nkey_sha256 = \"{}\"\n\
             [[approval_service.routes]]\nid = \"r\"\nrole = \"lead\"\ntiers = [{{ approvers = [\"a\"] }}]",
            hash_api_key("k")
        ))
    };
    assert!(observed_by("svc").is_ok());
    assert!(
        observed_by("someone_else").is_err(),
        "the observer must be one the runtime trusts"
    );
    assert!(parse(&route("tiers = [{ approvers = [\"ana\"] }]")).is_ok());
    assert!(parse("").is_err(), "no route");
    assert!(parse(&route("tiers = []")).is_err());
    assert!(parse(&route("tiers = [{ approvers = [] }]")).is_err());
    assert!(parse(&route("capabilities = [\"*\"]\ntiers = [{ approvers = [\"a\"] }]")).is_err());
    assert!(
        parse(&route(
            "tiers = [{ after_minutes = 30, approvers = [\"a\"] }, { approvers = [\"b\"] }]"
        ))
        .is_err(),
        "a later tier cannot open sooner"
    );
}
