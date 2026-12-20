//! Tower as the deployment's approval service (`[providers.approvals]` of each
//! runtime): durable requests, routing, escalation tiers and delegation, decided by
//! people signed in to Tower.
//!
//! ```toml
//! [approval_service]
//! trust_domain = "acme.example"          # the approvers' trust domain
//! observer = "svc_tower_approvals"       # who vouches for each decision
//! # Exactly the observers the runtimes' authority service vouches with, Tower's included.
//! trusted_observers = [
//!   { principal_id = "svc_control_plane", principal_type = "workload", trust_domain = "acme.example" },
//!   { principal_id = "svc_tower_approvals", principal_type = "workload", trust_domain = "acme.example" },
//! ]
//!
//! [[approval_service.gateways]]          # the key each runtime calls Tower with
//! source = "eu-support"
//! key_sha256 = "sha256:…"
//! # trusted_observers = [...]            # when this runtime's authority service differs
//!
//! [[approval_service.routes]]
//! id = "refunds"
//! capabilities = ["adp_payments.*"]      # exact ids, or a prefix ending in `*`
//! role = "finance_lead"                  # the entitlement the kernel sees
//! tiers = [
//!   { approvers = ["ana@acme.example", "ben@acme.example"] },
//!   { after_minutes = 30, approvers = ["cfo@acme.example"] },
//! ]
//!
//! [[approval_service.delegations]]
//! from = "ana@acme.example"
//! to = "dev@acme.example"
//! until = "2027-01-10T00:00:00Z"
//! ```
//!
//! - A runtime asks for an approval of one exact action. The first route matching its
//!   source and capability decides who may approve; with no route the request is
//!   refused, so the runtime blocks the call.
//! - Tier one may decide at once; each later tier once the request has waited
//!   `after_minutes`. Every tier reached stays eligible. A delegate decides on behalf of
//!   an approver who has been reached, until the delegation ends.
//! - The person who started the run never decides it, in person or as a delegate.
//! - Requests and their routes are stored when opened, so a configuration change does
//!   not change who may decide an open request. Each request and decision is recorded
//!   in Tower's signed journal.
//! - The runtime's lookup gets decision material the kernel verifies again: the exact
//!   action digest, the eligible approver, the role, no self-approval, the validity
//!   window. Tower checks the material with the same kernel function before answering.
//! - The kernel takes an approval only when its observers are exactly the ones the
//!   runtime's authority service vouches with. Add Tower's `observer` to that set, and
//!   give Tower the same set here.

use contextos_contract::canonical::sha256_canonical;
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};

/// How long a request stays open unless configured.
fn default_ttl_hours() -> u64 {
    168
}

fn default_workload() -> String {
    "workload".into()
}

#[derive(Debug, Clone, Deserialize, Serialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct Observer {
    pub principal_id: String,
    #[serde(default = "default_workload")]
    pub principal_type: String,
    pub trust_domain: String,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ApprovalServiceConfig {
    /// The approvers' trust domain, as the kernel sees each approver.
    pub trust_domain: String,
    /// Who vouches for each decision: one of `trusted_observers`.
    pub observer: String,
    /// The observers the runtimes' authority service vouches with, `observer` included.
    pub trusted_observers: Vec<Observer>,
    /// How long a request may wait for a decision.
    #[serde(default = "default_ttl_hours")]
    pub request_ttl_hours: u64,
    /// The runtimes that may ask, each with its own key.
    pub gateways: Vec<GatewayKey>,
    pub routes: Vec<Route>,
    #[serde(default)]
    pub delegations: Vec<Delegation>,
    /// Tower's public address, for links in messages (see [`crate::approval_channels`]).
    #[serde(default)]
    pub public_url: Option<String>,
    /// Who a Slack user or a mailbox is.
    #[serde(default)]
    pub people: Vec<crate::approval_channels::Person>,
    /// Where people hear of requests.
    #[serde(default)]
    pub channels: Vec<crate::approval_channels::Channel>,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct GatewayKey {
    /// The source id the runtime is known by in Tower.
    pub source: String,
    /// `sha256:<hex>` of the key the runtime's `[providers.approvals] token_env` holds.
    pub key_sha256: String,
    /// This runtime's trusted observers, when they differ from the service's.
    #[serde(default)]
    pub trusted_observers: Option<Vec<Observer>>,
}

#[derive(Debug, Clone, Deserialize, Serialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct Route {
    pub id: String,
    /// Capability ids, or prefixes ending in `*`; empty matches every capability.
    #[serde(default)]
    pub capabilities: Vec<String>,
    /// Source ids; empty matches every source.
    #[serde(default)]
    pub sources: Vec<String>,
    /// The approver role the decision carries.
    pub role: String,
    pub tiers: Vec<Tier>,
    /// Channels told when a request opens, reaches a later tier, and is decided.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub notify: Vec<String>,
}

#[derive(Debug, Clone, Deserialize, Serialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct Tier {
    /// Minutes the request waits before this tier may decide (0 for the first).
    #[serde(default)]
    pub after_minutes: u64,
    /// Tower principal ids.
    pub approvers: Vec<String>,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Delegation {
    pub from: String,
    pub to: String,
    /// Contract timestamp; the delegation ends then.
    pub until: String,
}

fn hash_ok(h: &str) -> bool {
    h.strip_prefix("sha256:")
        .is_some_and(|hex| hex.len() == 64 && hex.bytes().all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b)))
}

fn id_ok(v: &str) -> bool {
    !v.trim().is_empty() && v.len() <= 256 && contextos_contract::validation::is_contract_identifier(v)
}

impl ApprovalServiceConfig {
    pub fn check(&self) -> Result<(), String> {
        let fail = |m: String| Err(format!("[approval_service] {m}"));
        if !id_ok(&self.trust_domain) || !id_ok(&self.observer) {
            return fail("trust_domain and observer need non-empty identifiers".into());
        }
        let sets = std::iter::once(("the service", &self.trusted_observers)).chain(
            self.gateways
                .iter()
                .filter_map(|g| g.trusted_observers.as_ref().map(|o| (g.source.as_str(), o))),
        );
        for (whose, set) in sets {
            if set.iter().any(|o| {
                !id_ok(&o.principal_id)
                    || !id_ok(&o.trust_domain)
                    || !matches!(o.principal_type.as_str(), "workload" | "agent" | "person")
            }) {
                return fail(format!(
                    "trusted_observers of {whose} need ids, types and trust domains"
                ));
            }
            if !set.iter().any(|o| o.principal_id == self.observer) {
                return fail(format!(
                    "trusted_observers of {whose} must include the observer {}",
                    self.observer
                ));
            }
        }
        if self.request_ttl_hours == 0 || self.request_ttl_hours > 24 * 30 {
            return fail("request_ttl_hours must be 1 to 720".into());
        }
        if self.gateways.is_empty() {
            return fail("needs at least one [[approval_service.gateways]] key".into());
        }
        let mut keys = std::collections::BTreeSet::new();
        for g in &self.gateways {
            if !id_ok(&g.source) || !hash_ok(&g.key_sha256) || !keys.insert(&g.key_sha256) {
                return fail(format!(
                    "gateway {:?} needs a source and its own lowercase sha256: key hash",
                    g.source
                ));
            }
        }
        if self.routes.is_empty() {
            return fail("needs at least one route".into());
        }
        let mut ids = std::collections::BTreeSet::new();
        for r in &self.routes {
            if !id_ok(&r.id) || !ids.insert(&r.id) || !id_ok(&r.role) {
                return fail(format!("route {:?} needs a unique id and a role", r.id));
            }
            if r.capabilities
                .iter()
                .chain(&r.sources)
                .any(|c| c.trim().is_empty() || c == "*")
            {
                return fail(format!(
                    "route {}: capability and source names must not be empty or `*`",
                    r.id
                ));
            }
            if r.tiers.is_empty()
                || r.tiers
                    .iter()
                    .any(|t| t.approvers.is_empty() || !t.approvers.iter().all(|a| id_ok(a)))
            {
                return fail(format!("route {}: every tier needs approvers", r.id));
            }
            if r.tiers.windows(2).any(|w| w[0].after_minutes > w[1].after_minutes) {
                return fail(format!("route {}: tiers must not wait less than the tier before", r.id));
            }
        }
        for d in &self.delegations {
            if !id_ok(&d.from) || !id_ok(&d.to) || d.from == d.to {
                return fail("a delegation needs two different principals".into());
            }
            if !contextos_contract::validation::is_contract_timestamp(&d.until) {
                return fail(format!("delegation from {}: until must be a timestamp", d.from));
            }
        }
        Ok(())
    }

    /// The source a runtime's key belongs to, compared in constant time over every key.
    pub fn gateway(&self, token: &str) -> Option<&str> {
        use sha2::{Digest, Sha256};
        let presented = format!("sha256:{}", hex::encode(Sha256::digest(token.as_bytes())));
        let mut found = None;
        for g in &self.gateways {
            let same = g.key_sha256.len() == presented.len()
                && g.key_sha256
                    .bytes()
                    .zip(presented.bytes())
                    .fold(0u8, |acc, (a, b)| acc | (a ^ b))
                    == 0;
            if same {
                found = Some(g.source.as_str());
            }
        }
        found
    }

    /// The first route for `capability` on `source`.
    pub fn route(&self, source: &str, capability: &str) -> Option<&Route> {
        self.routes.iter().find(|r| {
            (r.sources.is_empty() || r.sources.iter().any(|s| s == source))
                && (r.capabilities.is_empty()
                    || r.capabilities.iter().any(|c| match c.strip_suffix('*') {
                        Some(prefix) => capability.starts_with(prefix),
                        None => c == capability,
                    }))
        })
    }

    /// The observers the runtime of `source` trusts.
    pub fn observers(&self, source: &str) -> &[Observer] {
        self.gateways
            .iter()
            .find(|g| g.source == source)
            .and_then(|g| g.trusted_observers.as_deref())
            .unwrap_or(&self.trusted_observers)
    }

    pub fn ttl_micros(&self) -> i64 {
        i64::try_from(self.request_ttl_hours).unwrap_or(720) * 3_600_000_000
    }
}

/// A request's id, derived from the action digest so a retried request is the same.
pub fn request_id(action_digest: &str) -> Option<String> {
    let hex = action_digest.strip_prefix("sha256:")?;
    (hex.len() == 64 && hex.bytes().all(|b| b.is_ascii_hexdigit())).then(|| format!("apr_{}", &hex[..32]))
}

/// How many tiers a request opened at `opened_us` has reached at `now_us`.
pub fn reached(tiers: &[Tier], opened_us: i64, now_us: i64) -> usize {
    let waited_minutes = u64::try_from((now_us - opened_us).max(0) / 60_000_000).unwrap_or(0);
    tiers.iter().take_while(|t| t.after_minutes <= waited_minutes).count()
}

/// Whom `principal` decides as on a request (themselves, or the approver they stand in
/// for), or `None` when they may not decide it now.
pub fn decides_as(
    tiers: &[Tier],
    reached: usize,
    delegations: &[Delegation],
    principal: &str,
    requester: &str,
    now: &str,
) -> Option<String> {
    if principal == requester {
        return None;
    }
    let eligible: Vec<&str> = tiers[..reached.min(tiers.len())]
        .iter()
        .flat_map(|t| t.approvers.iter().map(String::as_str))
        .collect();
    if eligible.contains(&principal) {
        return Some(principal.to_owned());
    }
    delegations
        .iter()
        .find(|d| {
            d.to == principal
                && d.from != requester
                && eligible.contains(&d.from.as_str())
                && contextos_contract::validation::compare_contract_times(now, &d.until)
                    == Some(std::cmp::Ordering::Less)
        })
        .map(|d| d.from.clone())
}

/// How many tiers `request` (the stored document) has reached at `now_us`, and whom
/// `principal` would decide it as then.
pub fn eligibility(
    config: &ApprovalServiceConfig,
    request: &Value,
    principal: &str,
    now_us: i64,
) -> (usize, Option<String>) {
    let tiers: Vec<Tier> = serde_json::from_value(request["route"]["tiers"].clone()).unwrap_or_default();
    let reached = reached(&tiers, request["opened_us"].as_i64().unwrap_or(i64::MAX), now_us);
    let requester = request["run"]["actor"]["principal_id"].as_str().unwrap_or_default();
    let now = contextos_contract::validation::format_unix_micros(now_us);
    let as_whom = decides_as(&tiers, reached, &config.delegations, principal, requester, &now);
    (reached, as_whom)
}

/// The people told when tiers `from..to` of a request are reached: their approvers and
/// whoever stands in for one of them now, never the requester.
pub fn to_tell(
    tiers: &[Tier],
    from: usize,
    to: usize,
    delegations: &[Delegation],
    requester: &str,
    now: &str,
) -> Vec<String> {
    let mut people: Vec<String> = Vec::new();
    for a in tiers[from.min(tiers.len())..to.min(tiers.len())]
        .iter()
        .flat_map(|t| &t.approvers)
    {
        let delegates = delegations.iter().filter(|d| {
            d.from == *a
                && contextos_contract::validation::compare_contract_times(now, &d.until)
                    == Some(std::cmp::Ordering::Less)
        });
        for p in std::iter::once(a).chain(delegates.map(|d| &d.to)) {
            if p != requester && !people.contains(p) {
                people.push(p.clone());
            }
        }
    }
    people
}

fn artifact(kind: &str, id: &str) -> Value {
    json!({"artifact_type": kind, "artifact_id": id, "version": "1",
        "sha256": sha256_canonical(&json!({"kind": kind, "id": id})).unwrap_or_default()})
}

/// A decision, as recorded.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Decided {
    pub decision: String,
    pub approver: String,
    pub on_behalf_of: Option<String>,
    pub decided_at: String,
}

/// Decision material the kernel verifies, for the one action `request` (the stored
/// request document) binds.
pub fn material(config: &ApprovalServiceConfig, request: &Value, decided: &Decided) -> Value {
    let (run, binding) = (&request["run"], &request["binding"]);
    let rid = request["id"].as_str().unwrap_or_default();
    let tenant = &binding["tenant_id"];
    let person = json!({"principal_id": decided.approver, "principal_type": "person",
        "trust_domain": config.trust_domain, "tenant_id": tenant});
    let observers: Vec<Value> = config
        .observers(request["source"].as_str().unwrap_or_default())
        .iter()
        .map(|o| {
            json!({"principal_id": o.principal_id, "principal_type": o.principal_type,
            "trust_domain": o.trust_domain, "tenant_id": tenant})
        })
        .collect();
    let observer = observers
        .iter()
        .find(|o| o["principal_id"] == config.observer.as_str())
        .cloned()
        .unwrap_or(Value::Null);
    let (opened, expires) = (&request["opened_at"], &request["expires_at"]);
    let role = &request["route"]["role"];
    let proposal = json!({"request_id": rid, "proposal_id": binding["proposal_id"], "run_id": binding["run_id"],
        "tenant_id": tenant, "operation_id": binding["operation_id"], "action_digest": request["action_digest"],
        "policy_refs": binding["policy_refs"], "authority_refs": binding["authority_refs"],
        "not_before": opened, "expires_at": expires});
    let mut approval_request = proposal.clone();
    for (k, v) in [
        ("approval_request_id", json!(rid)),
        ("requester", run["actor"].clone()),
        ("eligible_approvers", json!([person])),
        ("eligible_approver_roles", json!([role])),
        ("required_approvals", json!(1)),
        ("prohibit_self_approval", json!(true)),
        ("verification_ref", artifact("approval_request", rid)),
    ] {
        approval_request[k] = v;
    }
    let approval_id = format!("{rid}:1");
    let as_whom = decided.on_behalf_of.as_deref().unwrap_or(&decided.approver);
    let mut decision = proposal.clone();
    for (k, v) in [
        ("approval_id", json!(approval_id)),
        ("approval_request_id", json!(rid)),
        ("approver", person.clone()),
        ("decision", json!(decided.decision)),
        ("decided_at", json!(decided.decided_at)),
        (
            "verification_ref",
            artifact("approval_decision", &format!("{approval_id}:{as_whom}")),
        ),
    ] {
        decision[k] = v;
    }
    let observation = json!({"approval_id": approval_id,
        "decision_digest": sha256_canonical(&json!({"domain": "contextos.approval_decision.v1", "decision": decision})).unwrap_or_default(),
        "verification_ref": decision["verification_ref"], "verification_status": "verified",
        "observer": observer, "observed_at": decided.decided_at, "valid_until": expires});
    let entitlement = json!({"approver": person, "role_id": role, "approval_request_id": rid,
        "action_digest": request["action_digest"], "observer": observer, "verification_status": "verified",
        "verification_ref": artifact("entitlement", role.as_str().unwrap_or_default()),
        "observed_at": opened, "valid_until": expires});
    json!({"proposal": proposal, "request": approval_request, "decisions": [decision],
        "verification_observations": [observation], "entitlements": [entitlement], "trusted_observers": observers})
}

/// Reasons the kernel would refuse `material` for `binding` at `now`, besides the
/// decision itself being a denial. Empty when the material is sound.
pub fn kernel_check(binding: &Value, material: &Value, now: &str) -> Vec<String> {
    let mut input = material.clone();
    let rid = material["request"]["approval_request_id"].clone();
    input["binding"] = binding.clone();
    input["redemption_state"] =
        json!({"approval_request_id": rid, "revision": 0, "operation_id": null, "action_digest": null});
    input["evaluation_time"] = json!(now);
    contextos_kernel::authorization::validate_approval_binding(&input)
        .reason_codes
        .into_iter()
        .filter(|r| r != "approval_denied")
        .collect()
}
