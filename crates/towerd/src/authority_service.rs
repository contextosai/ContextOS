//! Tower as the deployment's authority service (`[providers.authority]` of each
//! runtime): grants issued by Tower's own principal from configured rules, kept in
//! Tower's store, journaled, and revocable by an operator.
//!
//! ```toml
//! [authority_service]
//! trust_domain = "acme.example"          # Tower's principals' trust domain
//! issuer = "svc_tower_authority"         # who issues every grant (the trusted issuer)
//! observer = "svc_tower_authority"       # who vouches for each grant; in trusted_observers
//! # The observers each runtime trusts, the same set as [approval_service] lists.
//! trusted_observers = [
//!   { principal_id = "svc_tower_authority", principal_type = "workload", trust_domain = "acme.example" },
//!   { principal_id = "svc_tower_controls", principal_type = "workload", trust_domain = "acme.example" },
//! ]
//!
//! [[authority_service.gateways]]         # the key each runtime calls Tower with
//! source = "eu-support"
//! key_sha256 = "sha256:…"
//!
//! [[authority_service.rules]]
//! id = "support-refunds"
//! principals = ["agt_support*"]          # exact ids, or a prefix ending in `*`
//! purposes = ["support.refund"]
//! capabilities = ["adp_payments.*"]
//! resources = ["order:*"]                # `*` alone: any; none listed: no resources
//! classifications = ["INTERNAL", "CONFIDENTIAL"]
//! amount_ceilings = [{ minor_units = 50000, currency = "EUR" }]
//! delegation_depth = 1
//! ```
//!
//! - The gateway never grants itself authority. The runtime sends the run (its
//!   authenticated actor, tenant, lineage) and the exact action binding; Tower issues
//!   the grant as `issuer`, a principal of its own, and vouches for it as `observer`.
//! - The first rule naming the run's actor (on that runtime and tenant) that covers the
//!   action grants it. The grant is scoped to exactly that action's purpose, capability,
//!   resources and destinations, the rule's classification labels and the ceiling in the
//!   action's currency. Anything no rule covers is refused, with the reason.
//! - A delegated run's grant chain starts at the root run's actor, whose rule must allow
//!   that many levels of delegation; each level narrows to the actor of the next run.
//!   The gateway attests the run links (it created them), so its own principal must be
//!   one of `trusted_observers` for delegated runs to be authorized.

use std::collections::BTreeSet;

use serde::{Deserialize, Serialize};
use serde_json::{Value, json};

pub use crate::approval_service::{GatewayKey, Observer};

/// Data classification labels, least sensitive first.
pub const CLASSIFICATIONS: [&str; 4] = ["PUBLIC", "INTERNAL", "CONFIDENTIAL", "RESTRICTED"];
/// The longest delegation chain Tower issues (the kernel's limit is 16).
pub const MAX_DELEGATION_DEPTH: u8 = 8;

fn default_audience() -> String {
    "contextosd".into()
}
fn default_grant_seconds() -> u64 {
    3_600
}
fn default_observation_seconds() -> u64 {
    300
}
fn default_skew_seconds() -> u64 {
    30
}

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AuthorityServiceConfig {
    /// The trust domain of Tower's `issuer` and `observer`, and the default for actors.
    pub trust_domain: String,
    /// Tower's principal that issues every grant: the runtimes' trusted issuer.
    pub issuer: String,
    /// Tower's principal that vouches for each grant: one of `trusted_observers`.
    pub observer: String,
    /// The audience every grant names; the runtimes' identity audience.
    #[serde(default = "default_audience")]
    pub audience: String,
    /// The observers the runtimes trust: Tower's own, a constraints service's, and the
    /// gateway's own principal when delegated runs are authorized.
    pub trusted_observers: Vec<Observer>,
    /// How long a grant lasts before Tower issues a new revision.
    #[serde(default = "default_grant_seconds")]
    pub grant_seconds: u64,
    /// How long one answer vouches for a grant.
    #[serde(default = "default_observation_seconds")]
    pub observation_seconds: u64,
    /// Clock difference tolerated between Tower and the runtimes.
    #[serde(default = "default_skew_seconds")]
    pub clock_skew_seconds: u64,
    pub gateways: Vec<GatewayKey>,
    pub rules: Vec<GrantRule>,
}

#[derive(Debug, Clone, Deserialize, Serialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct Amount {
    pub minor_units: u64,
    pub currency: String,
}

#[derive(Debug, Clone, Deserialize, Serialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct GrantRule {
    pub id: String,
    /// Actor principal ids, or prefixes ending in `*`.
    pub principals: Vec<String>,
    /// The actors' trust domain; the service's when unset.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub trust_domain: Option<String>,
    /// Source ids; empty matches every runtime.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub sources: Vec<String>,
    /// Tenant ids; empty matches every tenant.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub tenants: Vec<String>,
    /// User ids, or prefixes ending in `*`: the rule applies only to runs acting for
    /// such a user, as the gateway verified from a delegated credential. Empty: any
    /// run, with or without a user.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub users: Vec<String>,
    /// The rule applies only to runs for a user holding one of these roles (as the
    /// credential's issuer stated them). Empty: no role is needed.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub user_roles: Vec<String>,
    /// Purpose ids, or prefixes ending in `*`.
    pub purposes: Vec<String>,
    /// Capability ids, or prefixes ending in `*`.
    pub capabilities: Vec<String>,
    /// Resource ids, prefixes ending in `*`, or `*` for any; empty allows none.
    #[serde(default)]
    pub resources: Vec<String>,
    /// Destination ids, prefixes ending in `*`, or `*` for any; empty allows none.
    #[serde(default)]
    pub destinations: Vec<String>,
    /// Data classification labels the actions may touch.
    pub classifications: Vec<String>,
    /// The most one action may move, per currency; an action with an amount in another
    /// currency is refused.
    #[serde(default)]
    pub amount_ceilings: Vec<Amount>,
    /// How many levels of delegated runs the grant may be narrowed through.
    #[serde(default)]
    pub delegation_depth: u8,
    /// This rule's grant lifetime, when it differs from the service's.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub grant_seconds: Option<u64>,
}

fn id_ok(v: &str) -> bool {
    !v.trim().is_empty() && v.len() <= 256 && contextos_contract::validation::is_contract_identifier(v)
}

fn pattern_ok(p: &str, any_allowed: bool) -> bool {
    let p = p.trim();
    !p.is_empty() && p.len() <= 256 && (any_allowed || p != "*")
}

/// Whether `value` is `pattern`: an exact id, a prefix ending in `*`, or `*`.
pub fn matches(pattern: &str, value: &str) -> bool {
    match pattern.strip_suffix('*') {
        Some(prefix) => value.starts_with(prefix),
        None => pattern == value,
    }
}

fn any_match(patterns: &[String], value: &str) -> bool {
    patterns.iter().any(|p| matches(p, value))
}

/// The source a runtime's key belongs to, compared in constant time over every key.
pub fn key_source<'a>(keys: impl IntoIterator<Item = (&'a str, &'a str)>, token: &str) -> Option<&'a str> {
    use sha2::{Digest, Sha256};
    let presented = format!("sha256:{}", hex::encode(Sha256::digest(token.as_bytes())));
    let mut found = None;
    for (source, hash) in keys {
        let same = hash.len() == presented.len()
            && hash
                .bytes()
                .zip(presented.bytes())
                .fold(0u8, |acc, (a, b)| acc | (a ^ b))
                == 0;
        if same {
            found = Some(source);
        }
    }
    found
}

pub(crate) fn hash_ok(h: &str) -> bool {
    h.strip_prefix("sha256:")
        .is_some_and(|hex| hex.len() == 64 && hex.bytes().all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b)))
}

/// Checks runtime keys: at least one, each with a source and its own key hash.
pub(crate) fn check_keys<'a>(section: &str, keys: impl IntoIterator<Item = (&'a str, &'a str)>) -> Result<(), String> {
    let mut seen = BTreeSet::new();
    let mut any = false;
    for (source, hash) in keys {
        any = true;
        if !id_ok(source) || !hash_ok(hash) || !seen.insert(hash) {
            return Err(format!(
                "[{section}] gateway {source:?} needs a source and its own lowercase sha256: key hash"
            ));
        }
    }
    if any {
        Ok(())
    } else {
        Err(format!("[{section}] needs at least one [[{section}.gateways]] key"))
    }
}

pub(crate) fn check_observers(whose: &str, set: &[Observer], must_include: &str) -> Result<(), String> {
    if set.iter().any(|o| {
        !id_ok(&o.principal_id)
            || !id_ok(&o.trust_domain)
            || !matches!(o.principal_type.as_str(), "workload" | "agent" | "person")
    }) {
        return Err(format!(
            "trusted_observers of {whose} need ids, types and trust domains"
        ));
    }
    if !set.iter().any(|o| o.principal_id == must_include) {
        return Err(format!(
            "trusted_observers of {whose} must include the observer {must_include}"
        ));
    }
    Ok(())
}

fn seconds_ok(s: u64) -> bool {
    (1..=30 * 86_400).contains(&s)
}

impl GrantRule {
    fn check(&self) -> Result<(), String> {
        let fail = |m: &str| Err(format!("rule {:?}: {m}", self.id));
        if !id_ok(&self.id) {
            return fail("needs an id");
        }
        if self.principals.is_empty() || !self.principals.iter().all(|p| pattern_ok(p, false)) {
            return fail("principals must name actors (ids or prefixes ending in `*`, not `*`)");
        }
        if self.purposes.is_empty() || self.capabilities.is_empty() {
            return fail("needs purposes and capabilities");
        }
        if !self
            .purposes
            .iter()
            .chain(&self.capabilities)
            .chain(&self.sources)
            .chain(&self.tenants)
            .chain(&self.users)
            .chain(&self.user_roles)
            .all(|p| pattern_ok(p, false))
        {
            return fail("purposes, capabilities, sources, tenants, users and user_roles must not be empty or `*`");
        }
        if !self
            .resources
            .iter()
            .chain(&self.destinations)
            .all(|p| pattern_ok(p, true))
        {
            return fail("resources and destinations must not be empty");
        }
        if self.classifications.is_empty()
            || !self
                .classifications
                .iter()
                .all(|c| CLASSIFICATIONS.contains(&c.as_str()))
        {
            return fail("classifications must be PUBLIC, INTERNAL, CONFIDENTIAL or RESTRICTED");
        }
        let mut currencies = BTreeSet::new();
        for a in &self.amount_ceilings {
            let code = a.currency.len() == 3 && a.currency.bytes().all(|b| b.is_ascii_uppercase());
            if !code || !currencies.insert(&a.currency) || a.minor_units > (1 << 53) - 1 {
                return fail("each amount ceiling needs its own ISO 4217 currency and a safe integer");
            }
        }
        if self.delegation_depth > MAX_DELEGATION_DEPTH {
            return fail("delegation_depth must be at most 8");
        }
        if self.trust_domain.as_deref().is_some_and(|d| !id_ok(d)) || self.grant_seconds.is_some_and(|s| !seconds_ok(s))
        {
            return fail("trust_domain must be an identifier and grant_seconds 1 to 2592000");
        }
        Ok(())
    }
}

impl AuthorityServiceConfig {
    pub fn check(&self) -> Result<(), String> {
        let fail = |m: String| Err(format!("[authority_service] {m}"));
        if !id_ok(&self.trust_domain) || !id_ok(&self.issuer) || !id_ok(&self.observer) || !id_ok(&self.audience) {
            return fail("trust_domain, issuer, observer and audience need non-empty identifiers".into());
        }
        let sets = std::iter::once(("the service", &self.trusted_observers)).chain(
            self.gateways
                .iter()
                .filter_map(|g| g.trusted_observers.as_ref().map(|o| (g.source.as_str(), o))),
        );
        for (whose, set) in sets {
            check_observers(whose, set, &self.observer).or_else(&fail)?;
        }
        if !seconds_ok(self.grant_seconds) || !seconds_ok(self.observation_seconds) || self.clock_skew_seconds > 600 {
            return fail(
                "grant_seconds and observation_seconds must be 1 to 2592000, clock_skew_seconds at most 600".into(),
            );
        }
        check_keys(
            "authority_service",
            self.gateways.iter().map(|g| (g.source.as_str(), g.key_sha256.as_str())),
        )?;
        if self.rules.is_empty() {
            return fail("needs at least one [[authority_service.rules]]".into());
        }
        let mut ids = BTreeSet::new();
        for rule in &self.rules {
            rule.check().or_else(&fail)?;
            if !ids.insert(&rule.id) {
                return fail(format!("rule ids must be unique: {:?}", rule.id));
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

    /// The observers the runtime of `source` trusts.
    pub fn observers(&self, source: &str) -> &[Observer] {
        self.gateways
            .iter()
            .find(|g| g.source == source)
            .and_then(|g| g.trusted_observers.as_deref())
            .unwrap_or(&self.trusted_observers)
    }

    /// How long a grant under `rule` lasts, in seconds.
    pub fn grant_seconds(&self, rule: &GrantRule) -> u64 {
        rule.grant_seconds.unwrap_or(self.grant_seconds)
    }
}

fn observer_set(set: &[Observer]) -> BTreeSet<(&str, &str, &str)> {
    set.iter()
        .map(|o| {
            (
                o.principal_id.as_str(),
                o.principal_type.as_str(),
                o.trust_domain.as_str(),
            )
        })
        .collect()
}

/// Checks `[authority_service]` and `[constraints_service]`, and that they agree with
/// each other and with `[approval_service]`: the kernel takes a control attestation
/// only from a trusted observer, and an approval only when its observers are exactly
/// the authority service's.
pub fn check_services(config: &crate::Config) -> Result<(), String> {
    if let Some(c) = &config.constraints_service {
        c.check()?;
    }
    let Some(authority) = &config.authority_service else {
        return Ok(());
    };
    authority.check()?;
    if let Some(c) = &config.constraints_service {
        let vouches = authority
            .trusted_observers
            .iter()
            .any(|o| o.principal_id == c.observer && o.trust_domain == c.trust_domain);
        if !vouches {
            return Err(format!(
                "[authority_service] trusted_observers must include the constraints observer {}",
                c.observer
            ));
        }
    }
    if let Some(approvals) = &config.approval_service {
        if observer_set(&approvals.trusted_observers) != observer_set(&authority.trusted_observers) {
            return Err(
                "[approval_service] trusted_observers must be exactly [authority_service] trusted_observers".into(),
            );
        }
        for g in &authority.gateways {
            let theirs = approvals.gateways.iter().find(|a| a.source == g.source);
            if theirs.is_some_and(|a| {
                observer_set(approvals.observers(&a.source)) != observer_set(authority.observers(&g.source))
            }) {
                return Err(format!(
                    "the trusted_observers of runtime {} differ between [approval_service] and [authority_service]",
                    g.source
                ));
            }
        }
    }
    Ok(())
}

/// Why Tower grants nothing.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Refusal(pub String);

/// The rule that grants `binding` to `principal` on `source`, and the scope of the
/// grant (without `root_run_id`), or why nothing does. `depth` is how many delegated
/// levels below `principal` the action is taken.
pub fn decide<'a>(
    config: &'a AuthorityServiceConfig,
    source: &str,
    principal: &Value,
    user: Option<&Value>,
    binding: &Value,
    depth: usize,
) -> Result<(&'a GrantRule, Value), Refusal> {
    let tenant = binding["tenant_id"].as_str().unwrap_or_default();
    let id = principal["principal_id"].as_str().unwrap_or_default();
    let domain = principal["trust_domain"].as_str().unwrap_or_default();
    let named: Vec<&GrantRule> = config
        .rules
        .iter()
        .filter(|r| {
            any_match(&r.principals, id)
                && r.trust_domain.as_deref().unwrap_or(&config.trust_domain) == domain
                && (r.sources.is_empty() || any_match(&r.sources, source))
                && (r.tenants.is_empty() || any_match(&r.tenants, tenant))
        })
        .collect();
    if named.is_empty() {
        return Err(Refusal(format!(
            "No authority rule names {id} of {domain} on {source} for tenant {tenant}."
        )));
    }
    let mut first_gap = None;
    for rule in named {
        if let Err(gap) = user_covered(rule, user) {
            first_gap.get_or_insert(format!("Rule {} does not cover {gap}.", rule.id));
            continue;
        }
        match scope(rule, binding, depth) {
            Ok(scope) => return Ok((rule, scope)),
            Err(gap) => {
                first_gap.get_or_insert(format!("Rule {} does not cover {gap}.", rule.id));
            }
        }
    }
    Err(Refusal(first_gap.unwrap_or_default()))
}

/// Whether the run's user (if any) satisfies the rule's `users` and `user_roles`.
fn user_covered(rule: &GrantRule, user: Option<&Value>) -> Result<(), String> {
    if rule.users.is_empty() && rule.user_roles.is_empty() {
        return Ok(());
    }
    let Some(user) = user else {
        return Err("runs without a verified user".into());
    };
    let id = user["user_id"].as_str().unwrap_or_default();
    if !rule.users.is_empty() && !any_match(&rule.users, id) {
        return Err(format!("user {id}"));
    }
    if !rule.user_roles.is_empty() {
        let roles = user["roles"].as_array().map(Vec::as_slice).unwrap_or_default();
        if !roles
            .iter()
            .filter_map(Value::as_str)
            .any(|r| rule.user_roles.iter().any(|w| w == r))
        {
            return Err(format!(
                "user {id} without one of the roles {}",
                rule.user_roles.join(", ")
            ));
        }
    }
    Ok(())
}

/// The grant scope `rule` gives `binding`, or what it does not cover.
fn scope(rule: &GrantRule, binding: &Value, depth: usize) -> Result<Value, String> {
    let text = |k: &str| binding[k].as_str().unwrap_or_default().to_owned();
    let (purpose, capability) = (text("purpose_id"), text("capability_id"));
    if !any_match(&rule.purposes, &purpose) {
        return Err(format!("purpose {purpose}"));
    }
    if !any_match(&rule.capabilities, &capability) {
        return Err(format!("capability {capability}"));
    }
    let ids = |k: &str| -> Vec<String> {
        binding[k]
            .as_array()
            .into_iter()
            .flatten()
            .filter_map(|v| v.as_str().map(str::to_owned))
            .collect()
    };
    let (resources, destinations) = (ids("resource_ids"), ids("destination_ids"));
    if let Some(r) = resources.iter().find(|r| !any_match(&rule.resources, r)) {
        return Err(format!("resource {r}"));
    }
    if let Some(d) = destinations.iter().find(|d| !any_match(&rule.destinations, d)) {
        return Err(format!("destination {d}"));
    }
    let label = binding["action_risk"]["data_scope"].as_str().unwrap_or_default();
    if !rule.classifications.iter().any(|c| c == label) {
        return Err(format!("data classified {label}"));
    }
    if depth > usize::from(rule.delegation_depth) {
        return Err(format!(
            "a run delegated {depth} levels deep (it allows {})",
            rule.delegation_depth
        ));
    }
    let labels: Vec<&str> = CLASSIFICATIONS
        .iter()
        .copied()
        .filter(|c| rule.classifications.iter().any(|r| r == c))
        .collect();
    let mut scope = json!({"purpose_ids": [purpose], "capability_ids": [capability], "resource_ids": resources,
        "destination_ids": destinations, "classification_labels": labels, "argument_constraints": []});
    if let Some(amount) = binding.get("amount") {
        let currency = amount["currency"].as_str().unwrap_or_default();
        let minor = amount["minor_units"].as_u64().unwrap_or(u64::MAX);
        let Some(ceiling) = rule.amount_ceilings.iter().find(|a| a.currency == currency) else {
            return Err(format!("amounts in {currency}"));
        };
        if minor > ceiling.minor_units {
            return Err(format!(
                "{minor} minor units of {currency} (its ceiling is {})",
                ceiling.minor_units
            ));
        }
        scope["amount_ceiling"] = json!(ceiling);
    }
    Ok(scope)
}

#[cfg(test)]
#[path = "authority_service_tests.rs"]
mod tests;
