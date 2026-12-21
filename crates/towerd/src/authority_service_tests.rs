//! Unit tests of [`crate::authority_service`].

use super::*;

fn config() -> AuthorityServiceConfig {
    toml::from_str(
        r#"
        trust_domain = "acme.example"
        issuer = "svc_tower_authority"
        observer = "svc_tower_authority"
        trusted_observers = [{ principal_id = "svc_tower_authority", trust_domain = "acme.example" }]
        [[gateways]]
        source = "eu"
        key_sha256 = "sha256:0000000000000000000000000000000000000000000000000000000000000000"
        [[rules]]
        id = "refunds"
        principals = ["agt_support*"]
        purposes = ["support.refund"]
        capabilities = ["adp_payments.*"]
        resources = ["order:*"]
        classifications = ["CONFIDENTIAL", "INTERNAL"]
        amount_ceilings = [{ minor_units = 50000, currency = "EUR" }]
        delegation_depth = 1
        "#,
    )
    .unwrap()
}

fn binding(amount: u64, currency: &str) -> Value {
    json!({"tenant_id": "t1", "purpose_id": "support.refund", "capability_id": "adp_payments.refund",
        "resource_ids": ["order:1"], "destination_ids": [], "action_risk": {"data_scope": "CONFIDENTIAL"},
        "amount": {"minor_units": amount, "currency": currency}})
}

fn agent(id: &str) -> Value {
    json!({"principal_id": id, "principal_type": "workload", "trust_domain": "acme.example", "tenant_id": "t1"})
}

#[test]
fn a_rule_grants_exactly_the_action_and_nothing_else() {
    let c = config();
    c.check().unwrap();
    let (rule, scope) = decide(&c, "eu", &agent("agt_support_1"), None, &binding(120, "EUR"), 0).unwrap();
    assert_eq!(rule.id, "refunds");
    assert_eq!(scope["capability_ids"], json!(["adp_payments.refund"]));
    assert_eq!(scope["classification_labels"], json!(["INTERNAL", "CONFIDENTIAL"]));
    assert_eq!(
        scope["amount_ceiling"],
        json!({"minor_units": 50000, "currency": "EUR"})
    );
    let mut full = scope.clone();
    full["root_run_id"] = json!("run_1");
    assert!(contextos_kernel::authorization::valid_authority_scope(&full));

    let refused = |p: &str, b: &Value, d| decide(&c, "eu", &agent(p), None, b, d).unwrap_err().0;
    assert!(refused("agt_billing", &binding(1, "EUR"), 0).contains("No authority rule names agt_billing"));
    assert!(refused("agt_support_1", &binding(60_000, "EUR"), 0).contains("ceiling is 50000"));
    assert!(refused("agt_support_1", &binding(1, "USD"), 0).contains("amounts in USD"));
    assert!(refused("agt_support_1", &binding(1, "EUR"), 2).contains("2 levels deep"));
    let mut other = binding(1, "EUR");
    other["resource_ids"] = json!(["customer:9"]);
    assert!(refused("agt_support_1", &other, 0).contains("resource customer:9"));
    other = binding(1, "EUR");
    other["action_risk"]["data_scope"] = json!("RESTRICTED");
    assert!(refused("agt_support_1", &other, 0).contains("RESTRICTED"));
    assert!(decide(&c, "us", &agent("agt_support_1"), None, &binding(1, "EUR"), 0).is_ok());
}

#[test]
fn configuration_mistakes_are_refused() {
    let mut c = config();
    c.rules[0].principals = vec!["*".into()];
    assert!(c.check().unwrap_err().contains("principals"));
    c = config();
    c.observer = "someone_else".into();
    assert!(c.check().unwrap_err().contains("must include the observer"));
    c = config();
    c.rules[0].classifications = vec!["SECRET".into()];
    assert!(c.check().is_err());
    c = config();
    c.rules[0].delegation_depth = 9;
    assert!(c.check().is_err());
    c = config();
    c.rules.push(c.rules[0].clone());
    assert!(c.check().unwrap_err().contains("unique"));
}

#[test]
fn keys_match_in_constant_time_and_only_their_own() {
    use sha2::{Digest, Sha256};
    let hash = format!("sha256:{}", hex::encode(Sha256::digest(b"runtime-key")));
    let keys = [("eu", hash.as_str())];
    assert_eq!(key_source(keys, "runtime-key"), Some("eu"));
    assert_eq!(key_source(keys, "other"), None);
}

#[test]
fn the_services_must_agree_on_their_observers() {
    let key = format!("sha256:{}", "0".repeat(64));
    let config = |authority_observers: &str, approval_observers: &str| {
        crate::Config::parse(&format!(
            r#"
            [server]
            listen = "127.0.0.1:0"
            [journal]
            signing_seed_env = "SEED"
            key_id = "k"
            [authority_service]
            trust_domain = "td"
            issuer = "tower"
            observer = "tower"
            trusted_observers = [{authority_observers}]
            gateways = [{{ source = "eu", key_sha256 = "{key}" }}]
            rules = [{{ id = "r", principals = ["agt"], purposes = ["p"], capabilities = ["c"], classifications = ["PUBLIC"] }}]
            [constraints_service]
            trust_domain = "td"
            observer = "controls"
            gateways = [{{ source = "eu", key_sha256 = "{key}" }}]
            controls = [{{ control_id = "network.mediated", control_version = "1" }}]
            [approval_service]
            trust_domain = "td"
            observer = "tower"
            trusted_observers = [{approval_observers}]
            gateways = [{{ source = "eu", key_sha256 = "{key}" }}]
            routes = [{{ id = "r", role = "lead", tiers = [{{ approvers = ["ana"] }}] }}]
            "#
        ))
        .map(|_| ())
        .map_err(|e| e.to_string())
    };
    let both = r#"{ principal_id = "tower", trust_domain = "td" }, { principal_id = "controls", trust_domain = "td" }"#;
    let tower = r#"{ principal_id = "tower", trust_domain = "td" }"#;
    config(both, both).unwrap();
    assert!(config(tower, tower).unwrap_err().contains("constraints observer"));
    assert!(config(both, tower).unwrap_err().contains("exactly"));
}

#[test]
fn a_rule_can_require_the_verified_user_and_their_roles() {
    let mut c = config();
    c.rules[0].users = vec!["usr_*".into()];
    c.rules[0].user_roles = vec!["refund_approver".into()];
    let user = |id: &str, roles: Value| json!({"user_id": id, "actors": ["agt_support_1"], "roles": roles});
    let decide_for = |u: Option<&Value>| decide(&c, "eu", &agent("agt_support_1"), u, &binding(120, "EUR"), 0);
    assert!(decide_for(Some(&user("usr_771", json!(["refund_approver"])))).is_ok());
    let refused = |u: Option<&Value>| decide_for(u).unwrap_err().0;
    assert!(refused(None).contains("without a verified user"));
    assert!(refused(Some(&user("svc_batch", json!(["refund_approver"])))).contains("user svc_batch"));
    assert!(refused(Some(&user("usr_771", json!(["viewer"])))).contains("refund_approver"));
}
