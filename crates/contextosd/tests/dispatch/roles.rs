//! Named roles end to end: keys bound to roles instead of scopes run agents, show their
//! roles and effective scopes, and a deployment-wide binding reaches the runtime-wide
//! controls that a tenant-bound one does not.

use contextosd::auth::hash_api_key;
use contextosd::config::{ApiKey, TenantPrincipal};
use serde_json::{Value, json};

use crate::harness::*;

fn key(raw: &str, tenant: &str, principal: &str, roles: &[&str], deployment_roles: &[&str]) -> ApiKey {
    ApiKey {
        key_sha256: hash_api_key(raw),
        tenant_id: tenant.into(),
        principal_id: principal.into(),
        scopes: Vec::new(),
        agent_ids: None,
        key_id: None,
        expires_at: None,
        roles: roles.iter().map(|r| (*r).to_owned()).collect(),
        deployment_roles: deployment_roles.iter().map(|r| (*r).to_owned()).collect(),
    }
}

async fn call(w: &World, method: &str, path: &str, key: &str, body: Option<Value>) -> (u16, Value) {
    let client = reqwest::Client::new();
    let request = match method {
        "GET" => client.get(format!("{}{path}", w.base)),
        _ => client.post(format!("{}{path}", w.base)),
    };
    let request = match body {
        Some(b) => request.json(&b),
        None => request,
    };
    let response = request.bearer_auth(key).send().await.unwrap();
    let status = response.status().as_u16();
    (status, response.json().await.unwrap_or(Value::Null))
}

#[tokio::test]
async fn keys_bound_to_roles_act_with_the_roles_scopes() {
    let w = world_with(&ALL_CONTROLS, 1, |c| {
        // The orchestrator's key names roles instead of scopes.
        let orchestrator = c
            .api_keys
            .iter_mut()
            .find(|k| k.principal_id == "svc_orchestrator")
            .unwrap();
        orchestrator.scopes.clear();
        orchestrator.roles = vec!["agent_runtime".into(), "auditor".into()];
        c.api_keys
            .push(key("auditor-key", TENANT, "svc_audit", &["auditor"], &[]));
    })
    .await;
    assert_eq!(admit(&w, &run_body("run_roles", 1200)).await.status(), 201);

    let (status, deployment) = call(&w, "GET", "/v1/deployment", "acme-key", None).await;
    assert_eq!(status, 200, "{deployment}");
    let caller = &deployment["caller"];
    assert_eq!(caller["roles"], json!(["agent_runtime", "auditor"]), "{caller}");
    assert_eq!(caller["deployment_wide"], false);
    for scope in ["compile", "admit", "dispatch", "reconcile", "audit:read"] {
        assert!(
            caller["scopes"].as_array().unwrap().contains(&json!(scope)),
            "{scope}: {caller}"
        );
    }

    // An auditor reads the chain and does not run agents.
    let (status, _) = call(&w, "GET", "/v1/audit/verify", "auditor-key", None).await;
    assert_eq!(status, 200);
    let (status, _) = call(&w, "POST", "/v1/runs", "auditor-key", Some(run_body("run_auditor", 10))).await;
    assert_eq!(status, 403);
}

#[tokio::test]
async fn a_deployment_wide_operator_reaches_the_runtime_wide_controls() {
    let w = world_with(&ALL_CONTROLS, 1, |c| {
        c.guards.quarantine_releasers = vec![TenantPrincipal {
            tenant_id: TENANT.into(),
            principal_id: "svc_oncall".into(),
        }];
        c.api_keys
            .push(key("platform-key", "tenant_other", "svc_platform", &[], &["operator"]));
        c.api_keys.push(key(
            "tenant-ops-key",
            "tenant_other",
            "svc_tenant_ops",
            &["operator"],
            &[],
        ));
    })
    .await;
    let (_, deployment) = call(&w, "GET", "/v1/deployment", "platform-key", None).await;
    assert_eq!(deployment["caller"]["deployment_wide"], true, "{deployment}");

    let release = json!({"capability_id": "adp_payments.issue_refund", "reason": "reviewed: benign rollback"});
    let (status, body) = call(
        &w,
        "POST",
        "/v1/upstream/quarantine/release",
        "tenant-ops-key",
        Some(release.clone()),
    )
    .await;
    assert_eq!(
        (status, body["error"]["code"].as_str()),
        (403, Some("quarantine_release_forbidden"))
    );
    let (status, body) = call(
        &w,
        "POST",
        "/v1/upstream/quarantine/release",
        "platform-key",
        Some(release),
    )
    .await;
    assert_eq!(
        (status, body["error"]["code"].as_str()),
        (404, Some("not_quarantined")),
        "{body}"
    );

    let stop = json!({"kind": "global", "target": "*", "reason": "INC-401: platform-wide stop"});
    let (status, body) = call(&w, "POST", "/v1/revocations", "tenant-ops-key", Some(stop.clone())).await;
    assert_eq!(
        (status, body["error"]["code"].as_str()),
        (403, Some("global_kill_switch_forbidden"))
    );
    let (status, body) = call(&w, "POST", "/v1/revocations", "platform-key", Some(stop)).await;
    assert_eq!(status, 200, "{body}");
    assert_eq!(admit(&w, &run_body("run_stopped", 1200)).await.status(), 403);
}
