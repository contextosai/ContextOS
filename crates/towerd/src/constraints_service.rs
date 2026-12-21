//! Tower as the deployment's constraints service (`[providers.constraints]` of each
//! runtime): attestations of the independent controls a run requires, from what the
//! organization has configured as enforced, vouched for by Tower's own principal.
//!
//! ```toml
//! [constraints_service]
//! trust_domain = "acme.example"
//! observer = "svc_tower_controls"        # one of the runtimes' trusted observers
//!
//! [[constraints_service.gateways]]
//! source = "eu-support"
//! key_sha256 = "sha256:…"
//!
//! [[constraints_service.controls]]
//! control_id = "network.mediated"
//! control_version = "1"
//! evidence = "https://wiki.acme.example/controls/egress-proxy"
//! # enforced = true                     # false: listed, but attested as not enforced
//! # sources = ["eu-support"]             # where it is enforced; empty: every runtime
//! # tenants = ["tenant_acme"]            # for whom; empty: every tenant
//! # policies = ["refund_policy"]         # only under these policy bundles
//! ```
//!
//! - A control is attested `allow` only when an entry with its id and version is
//!   enforced on the runtime, for the run's tenant and, when `policies` is set, under
//!   one of the run's policy bundles. Every other control, unknown ones included, is
//!   attested `deny`: the kernel refuses the action (`required_constraint_failed`).
//! - Each attestation binds the exact action digest and the run's policy refs, and
//!   names the configured entry by digest, so a configuration change is visible in it.
//! - Every denial is recorded in Tower's signed journal.

use std::collections::BTreeSet;

use contextos_contract::canonical::sha256_canonical;
use contextos_contract::validation::format_unix_micros;
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};

use crate::authority_service::{check_keys, key_source, matches};

fn default_observation_seconds() -> u64 {
    300
}
fn default_skew_seconds() -> u64 {
    30
}
fn default_true() -> bool {
    true
}

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ConstraintsServiceConfig {
    /// The trust domain of Tower's `observer`.
    pub trust_domain: String,
    /// Tower's principal that vouches for each attestation; the runtimes' authority
    /// service must list it among its trusted observers.
    pub observer: String,
    /// How long one attestation holds.
    #[serde(default = "default_observation_seconds")]
    pub observation_seconds: u64,
    /// Clock difference tolerated between Tower and the runtimes.
    #[serde(default = "default_skew_seconds")]
    pub clock_skew_seconds: u64,
    pub gateways: Vec<ServiceKey>,
    pub controls: Vec<Control>,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ServiceKey {
    pub source: String,
    /// `sha256:<hex>` of the key the runtime's `[providers.constraints] token_env` holds.
    pub key_sha256: String,
}

#[derive(Debug, Clone, Deserialize, Serialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct Control {
    pub control_id: String,
    pub control_version: String,
    /// Whether the control is enforced where this entry applies.
    #[serde(default = "default_true")]
    pub enforced: bool,
    /// Source ids, or prefixes ending in `*`; empty: every runtime.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub sources: Vec<String>,
    /// Tenant ids, or prefixes ending in `*`; empty: every tenant.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub tenants: Vec<String>,
    /// Policy bundle ids (`artifact_id` of a policy ref) the run must be under.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub policies: Vec<String>,
    /// Where the control's enforcement is shown (a runbook, a test report).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub evidence: Option<String>,
}

fn id_ok(v: &str) -> bool {
    !v.trim().is_empty() && v.len() <= 256 && contextos_contract::validation::is_contract_identifier(v)
}

impl ConstraintsServiceConfig {
    pub fn check(&self) -> Result<(), String> {
        let fail = |m: String| Err(format!("[constraints_service] {m}"));
        if !id_ok(&self.trust_domain) || !id_ok(&self.observer) {
            return fail("trust_domain and observer need non-empty identifiers".into());
        }
        if !(1..=86_400).contains(&self.observation_seconds) || self.clock_skew_seconds > 600 {
            return fail("observation_seconds must be 1 to 86400 and clock_skew_seconds at most 600".into());
        }
        check_keys(
            "constraints_service",
            self.gateways.iter().map(|g| (g.source.as_str(), g.key_sha256.as_str())),
        )?;
        if self.controls.is_empty() {
            return fail("needs at least one [[constraints_service.controls]]".into());
        }
        let mut seen = BTreeSet::new();
        for c in &self.controls {
            if !id_ok(&c.control_id) || !id_ok(&c.control_version) {
                return fail("each control needs a control_id and a control_version".into());
            }
            let scoped = c.sources.iter().chain(&c.tenants).chain(&c.policies);
            if scoped.clone().any(|s| s.trim().is_empty() || s == "*" || s.len() > 256)
                || c.evidence
                    .as_ref()
                    .is_some_and(|e| e.trim().is_empty() || e.len() > 2048)
            {
                return fail(format!(
                    "control {}: sources, tenants and policies must not be empty or `*`; evidence up to 2048 bytes",
                    c.control_id
                ));
            }
            if !seen.insert((&c.control_id, &c.control_version, &c.sources, &c.tenants, &c.policies)) {
                return fail(format!("control {} is listed twice", c.control_id));
            }
        }
        Ok(())
    }

    /// The source a runtime's key belongs to.
    pub fn gateway(&self, token: &str) -> Option<&str> {
        key_source(
            self.gateways.iter().map(|g| (g.source.as_str(), g.key_sha256.as_str())),
            token,
        )
    }
}

/// The first entry for `control` that applies to the run, if any.
fn entry<'a>(
    config: &'a ConstraintsServiceConfig,
    source: &str,
    tenant: &str,
    policies: &[&str],
    control: &Value,
) -> Option<&'a Control> {
    config.controls.iter().find(|c| {
        control["control_id"] == c.control_id.as_str()
            && control["control_version"] == c.control_version.as_str()
            && (c.sources.is_empty() || c.sources.iter().any(|s| matches(s, source)))
            && (c.tenants.is_empty() || c.tenants.iter().any(|s| matches(s, tenant)))
            && (c.policies.is_empty() || c.policies.iter().any(|p| policies.contains(&p.as_str())))
    })
}

/// Attestations for each required control of a run on `source`, at `now_us`, and the
/// ids of the controls denied.
pub fn attest(
    config: &ConstraintsServiceConfig,
    source: &str,
    run: &Value,
    required: &[Value],
    action_digest: &str,
    now_us: i64,
) -> (Vec<Value>, Vec<String>) {
    let tenant = run["tenant_id"].as_str().unwrap_or_default();
    let policy_refs = run["policy_refs"].clone();
    let policies: Vec<&str> = policy_refs
        .as_array()
        .into_iter()
        .flatten()
        .filter_map(|r| r["artifact_id"].as_str())
        .collect();
    let observer = json!({"principal_id": config.observer, "principal_type": "workload",
        "trust_domain": config.trust_domain, "tenant_id": tenant});
    let skew = i64::try_from(config.clock_skew_seconds).unwrap_or(0) * 1_000_000;
    let hold = i64::try_from(config.observation_seconds).unwrap_or(0) * 1_000_000;
    let (observed_at, valid_until) = (format_unix_micros(now_us - skew), format_unix_micros(now_us + hold));
    let mut denied = Vec::new();
    let observations = required
        .iter()
        .map(|control| {
            let found = entry(config, source, tenant, &policies, control);
            let allow = found.is_some_and(|c| c.enforced);
            if !allow {
                denied.push(control["control_id"].as_str().unwrap_or_default().to_owned());
            }
            let id = control["control_id"].as_str().unwrap_or_default();
            let basis = json!({"source": source, "tenant": tenant, "control": control, "entry": found});
            json!({"control": control, "action_digest": action_digest, "policy_refs": policy_refs,
                "verdict": if allow { "allow" } else { "deny" }, "verification_status": "verified",
                "verification_ref": {"artifact_type": "control_attestation", "artifact_id": id,
                    "version": control["control_version"], "sha256": sha256_canonical(&basis).unwrap_or_default()},
                "observer": observer, "observed_at": observed_at, "valid_until": valid_until})
        })
        .collect();
    (observations, denied)
}

/// Checks the request a runtime sends: a run with its tenant and policy refs, the
/// required controls, and a sha256 action digest.
pub fn check_request(run: &Value, required: &Value, action_digest: &Value) -> Result<(), String> {
    use contextos_contract::shape::{is_artifact_ref, is_control_ref, is_digest, is_identifier};
    if !is_identifier(&run["tenant_id"]) || !is_identifier(&run["run_id"]) {
        return Err("the run needs a tenant_id and a run_id".into());
    }
    if !run["policy_refs"]
        .as_array()
        .is_some_and(|r| !r.is_empty() && r.len() <= 128 && r.iter().all(is_artifact_ref))
    {
        return Err("the run needs its policy_refs".into());
    }
    if !required
        .as_array()
        .is_some_and(|r| r.len() <= 128 && r.iter().all(is_control_ref))
    {
        return Err("required_controls must be up to 128 control refs".into());
    }
    if !is_digest(action_digest) {
        return Err("action_digest must be a sha256 digest".into());
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn config() -> ConstraintsServiceConfig {
        toml::from_str(
            r#"
            trust_domain = "acme.example"
            observer = "svc_tower_controls"
            [[gateways]]
            source = "eu"
            key_sha256 = "sha256:0000000000000000000000000000000000000000000000000000000000000000"
            [[controls]]
            control_id = "network.mediated"
            control_version = "1"
            [[controls]]
            control_id = "data.flow_policy"
            control_version = "1"
            tenants = ["tenant_acme"]
            policies = ["refund_policy"]
            [[controls]]
            control_id = "effects.reconciled"
            control_version = "1"
            enforced = false
            "#,
        )
        .unwrap()
    }

    fn control(id: &str, version: &str) -> Value {
        json!({"control_id": id, "control_version": version})
    }

    #[test]
    fn only_configured_enforced_controls_are_allowed() {
        let c = config();
        c.check().unwrap();
        let policy = json!({"artifact_type": "policy_bundle", "artifact_id": "refund_policy", "version": "1",
            "sha256": format!("sha256:{}", "ab".repeat(32))});
        let run = json!({"run_id": "r1", "tenant_id": "tenant_acme", "policy_refs": [policy]});
        let required = [
            control("network.mediated", "1"),
            control("network.mediated", "2"),
            control("data.flow_policy", "1"),
            control("effects.reconciled", "1"),
            control("identity.authenticated", "1"),
        ];
        let digest = format!("sha256:{}", "cd".repeat(32));
        check_request(&run, &json!(required), &json!(digest)).unwrap();
        let (observations, denied) = attest(&c, "eu", &run, &required, &digest, 1_800_000_000_000_000);
        let verdicts: Vec<&str> = observations.iter().map(|o| o["verdict"].as_str().unwrap()).collect();
        assert_eq!(verdicts, ["allow", "deny", "allow", "deny", "deny"]);
        assert_eq!(
            denied,
            ["network.mediated", "effects.reconciled", "identity.authenticated"]
        );
        assert_eq!(observations[0]["observer"]["tenant_id"], "tenant_acme");

        let other_tenant = json!({"run_id": "r1", "tenant_id": "tenant_beta", "policy_refs": run["policy_refs"]});
        let (o, _) = attest(&c, "eu", &other_tenant, &required[2..3], &digest, 0);
        assert_eq!(o[0]["verdict"], "deny");
        assert!(check_request(&run, &json!(required), &json!("nope")).is_err());
    }

    #[test]
    fn configuration_mistakes_are_refused() {
        let mut c = config();
        c.controls[0].sources = vec!["*".into()];
        assert!(c.check().is_err());
        c = config();
        c.controls.push(c.controls[0].clone());
        assert!(c.check().unwrap_err().contains("twice"));
        c = config();
        c.gateways.clear();
        assert!(c.check().is_err());
    }
}
