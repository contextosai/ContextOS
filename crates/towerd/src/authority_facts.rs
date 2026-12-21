//! The authority facts a runtime gets for one stored grant (see
//! [`crate::authority_service`]): the authenticated actor, the grant chain from Tower's
//! issuer to the run's actor, and Tower's observation of each grant, revocation
//! included. Tower checks them with the kernel's own function before answering.

use contextos_contract::canonical::sha256_canonical;
use contextos_contract::validation::format_unix_micros;
use serde_json::{Value, json};

use crate::authority_service::AuthorityServiceConfig;

fn principal(id: &str, trust_domain: &str, tenant: &str) -> Value {
    json!({"principal_id": id, "principal_type": "workload", "trust_domain": trust_domain, "tenant_id": tenant})
}

/// The observers the runtime of `source` trusts, for `tenant`.
pub fn observers(config: &AuthorityServiceConfig, source: &str, tenant: &str) -> Vec<Value> {
    config
        .observers(source)
        .iter()
        .map(|o| {
            json!({"principal_id": o.principal_id, "principal_type": o.principal_type,
            "trust_domain": o.trust_domain, "tenant_id": tenant})
        })
        .collect()
}

/// Grant ids along a stored grant's chain, root first.
pub fn grant_ids(doc: &Value) -> Vec<String> {
    let id = doc["id"].as_str().unwrap_or_default();
    let levels = doc["subjects"].as_array().map_or(0, Vec::len);
    (0..levels)
        .map(|k| if k == 0 { id.to_owned() } else { format!("{id}.{k}") })
        .collect()
}

/// The grant chain of a stored grant, leaf first: Tower's issuer grants the root
/// run's actor, and each delegated level narrows to the next run's actor.
pub fn grants(config: &AuthorityServiceConfig, doc: &Value) -> Vec<Value> {
    let tenant = doc["tenant"].as_str().unwrap_or_default();
    let subjects = doc["subjects"].as_array().cloned().unwrap_or_default();
    let depth = doc["delegation_depth"].as_u64().unwrap_or(0);
    let revision = doc["revision"].as_u64().unwrap_or(1).to_string();
    let ids = grant_ids(doc);
    let mut chain = Vec::with_capacity(subjects.len());
    for (k, subject) in subjects.iter().enumerate() {
        let issuer = if k == 0 {
            principal(&config.issuer, &config.trust_domain, tenant)
        } else {
            subjects[k - 1].clone()
        };
        let core = json!({"grant_id": ids[k], "grant_revision": revision, "issuer": issuer, "subject": subject,
            "audience": config.audience, "scope": doc["scope"], "not_before": doc["not_before"],
            "expires_at": doc["expires_at"]});
        let mut grant = core.clone();
        grant["delegation_depth_remaining"] = json!(depth.saturating_sub(k as u64));
        grant["verification_ref"] = json!({"artifact_type": "authority_grant", "artifact_id": ids[k],
            "version": revision, "sha256": sha256_canonical(&core).unwrap_or_default()});
        if k > 0 {
            grant["parent_grant_ref"] = json!({"grant_id": ids[k - 1], "grant_revision": revision});
        }
        chain.push(grant);
    }
    chain.reverse();
    chain
}

/// The facts for `run` from the stored grant `doc`, as of `now_us`.
pub fn facts(config: &AuthorityServiceConfig, doc: &Value, run: &Value, now_us: i64) -> Value {
    let source = doc["source"].as_str().unwrap_or_default();
    let tenant = doc["tenant"].as_str().unwrap_or_default();
    let skew = i64::try_from(config.clock_skew_seconds).unwrap_or(0) * 1_000_000;
    let vouch = i64::try_from(config.observation_seconds).unwrap_or(0) * 1_000_000;
    let expires_us = doc["expires_us"].as_i64().unwrap_or(now_us);
    let (observed_at, valid_until) = (
        format_unix_micros(now_us - skew),
        format_unix_micros((now_us + vouch).min(expires_us)),
    );
    let trusted = observers(config, source, tenant);
    let observer = trusted
        .iter()
        .find(|o| o["principal_id"] == config.observer.as_str())
        .cloned()
        .unwrap_or(Value::Null);
    let revocation = if doc["status"] == "revoked" {
        "revoked"
    } else {
        "active"
    };
    let grants = grants(config, doc);
    let observations: Vec<Value> = grants
        .iter()
        .map(|g| {
            json!({"grant_id": g["grant_id"], "grant_revision": g["grant_revision"],
            "grant_digest": sha256_canonical(&json!({"domain": "contextos.authority_grant.v1", "grant": g})).unwrap_or_default(),
            "verification_ref": g["verification_ref"], "verification_status": "verified",
            "observed_at": observed_at, "valid_until": valid_until, "revocation_status": revocation,
            "observer": observer})
        })
        .collect();
    let actor = &run["actor"];
    let authenticated = json!({"principal": actor, "audience": config.audience,
        "root_run_id": doc["root_run_id"], "run_id": run["run_id"], "mandate_kind": "workload",
        "trusted_issuers": [principal(&config.issuer, &config.trust_domain, tenant)],
        "trusted_observers": trusted, "verification_status": "verified",
        "verification_ref": {"artifact_type": "authentication", "artifact_id": run["run_id"], "version": "1",
            "sha256": sha256_canonical(&json!({"source": source, "run_id": run["run_id"], "actor": actor})).unwrap_or_default()},
        "observed_at": observed_at, "valid_until": format_unix_micros(now_us + vouch)});
    json!({"authenticated": authenticated,
        "leaf_grant_ref": {"grant_id": grants[0]["grant_id"], "grant_revision": grants[0]["grant_revision"]},
        "grants": grants, "observations": observations, "run_links": []})
}

/// Reasons the kernel would refuse `facts` for `binding` at `now`, besides a revoked
/// grant (which the runtime should hear about as such). Run links of a delegated run
/// are the gateway's to attest; here they are stood in for by Tower's observer.
pub fn kernel_check(binding: &Value, facts: &Value, run: &Value, now: &str) -> Vec<String> {
    let mut binding = binding.clone();
    binding["authority_refs"] = Value::Array(
        facts["grants"]
            .as_array()
            .into_iter()
            .flatten()
            .map(|g| g["verification_ref"].clone())
            .collect(),
    );
    let observer = facts["observations"][0]["observer"].clone();
    let links: Vec<Value> = run["ancestry"]
        .as_array()
        .into_iter()
        .flatten()
        .map(|l| {
            json!({"parent_run_id": l["parent_run_id"], "child_run_id": l["child_run_id"],
            "root_run_id": run["root_run_id"], "tenant_id": run["tenant_id"], "subject": l["subject"],
            "observer": observer, "verification_status": "verified",
            "verification_ref": {"artifact_type": "run_link", "artifact_id": l["child_run_id"], "version": "1",
                "sha256": sha256_canonical(l).unwrap_or_default()},
            "observed_at": facts["authenticated"]["observed_at"], "valid_until": facts["authenticated"]["valid_until"]})
        })
        .collect();
    let input = json!({"binding": binding, "authenticated": facts["authenticated"],
        "leaf_grant_ref": facts["leaf_grant_ref"], "grants": facts["grants"], "observations": facts["observations"],
        "run_links": links, "evaluation_time": now});
    contextos_kernel::authorization::validate_authority(&input)
        .reason_codes
        .into_iter()
        .filter(|r| r != "grant_revoked")
        .collect()
}
