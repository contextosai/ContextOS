//! Guard documents: per-tenant, versioned replacements for some of the deployment's
//! runtime guards, taking effect without a restart.
//!
//! The deployment's configuration file sets the baseline [`GuardSet`]. A tenant's
//! active guard document replaces it for that tenant's calls; a staged document is
//! either applied to a cohort of runs (a sticky share by run, and named agents) or, in
//! shadow, evaluated beside the active guards on every call without deciding anything:
//! where the two would differ, the call's audit carries `guard_shadow_diff`. A tenant
//! whose document could not be loaded is refused outright (`guard_document_invalid`)
//! rather than run under guards nobody approved.
//!
//! The store-backed lifecycle (draft, two-person approval, staging, activation,
//! rollback) and the reload that calls [`GuardDocuments::set`] on every replica live in
//! the server. Every audit entry a governed call writes under a document records its
//! `guard_version`.

use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::sync::{Arc, PoisonError, RwLock};

use contextos_contract::canonical::sha256_canonical;
use contextos_store::{AppendLog, DocumentStore};
use serde_json::{Value, json};

use crate::admission::RunAdmission;
use crate::change_windows::{self, WindowAction};
use crate::content_scan::{self, ArgumentScan};
use crate::environment_guard::EnvironmentPolicy;
use crate::manifest::CapabilityManifest;
use crate::risk_tiers::{RiskTier, TierAction, TierPolicy};
use crate::{Gateway, GatewayError, Pipeline};

/// The runtime guards a guard document may set.
#[derive(Debug, Clone, Default)]
pub struct GuardSet {
    /// Identical tool calls a run may make before the next is refused; `None` is off.
    pub loop_limit: Option<u64>,
    /// Refuse a new operation repeating an effect the run already applied.
    pub refuse_repeated_effects: bool,
    /// Built-in secret scanning of arguments and results.
    pub secret_scan: content_scan::SecretScan,
    /// The environment this gateway serves for the tenant.
    pub environments: Option<EnvironmentPolicy>,
    /// What each capability's risk tier needs.
    pub risk_tiers: Option<TierPolicy>,
    /// Freezes and recurring windows.
    pub change_windows: Vec<change_windows::ChangeWindow>,
}

/// A guard document version, by number and content digest.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct GuardVersion {
    pub version: u64,
    pub digest: String,
}

/// A version approved for a cohort, or for shadow evaluation.
#[derive(Debug, Clone)]
pub struct Staging {
    pub version: GuardVersion,
    pub guards: Arc<GuardSet>,
    /// Share of runs (by a hash of tenant and root run id) decided by the staged version.
    pub percent: u8,
    /// Agents whose runs are decided by the staged version.
    pub agents: BTreeSet<String>,
    /// Evaluate on every call without enforcing (cohort ignored).
    pub shadow: bool,
}

/// One tenant's loaded guard documents.
#[derive(Debug, Clone, Default)]
pub struct TenantGuards {
    /// The active version; `None` leaves the configuration file's guards in effect.
    pub active: Option<(GuardVersion, Arc<GuardSet>)>,
    pub staged: Option<Staging>,
    /// Why the tenant's documents could not be loaded; every call is refused.
    pub invalid: Option<String>,
}

/// Every tenant's loaded guard documents, shared by the gateway and the reload that
/// keeps them current.
#[derive(Debug, Clone, Default)]
pub struct GuardDocuments(Arc<RwLock<HashMap<String, Arc<TenantGuards>>>>);

impl GuardDocuments {
    /// Replaces (`Some`) or clears (`None`) a tenant's loaded documents.
    pub fn set(&self, tenant_id: &str, guards: Option<TenantGuards>) {
        let mut map = self.0.write().unwrap_or_else(PoisonError::into_inner);
        match guards {
            Some(g) => map.insert(tenant_id.to_owned(), Arc::new(g)),
            None => map.remove(tenant_id),
        };
    }

    #[must_use]
    pub fn get(&self, tenant_id: &str) -> Option<Arc<TenantGuards>> {
        self.0
            .read()
            .unwrap_or_else(PoisonError::into_inner)
            .get(tenant_id)
            .cloned()
    }
}

/// The guards one call runs under.
#[derive(Debug, Clone)]
pub struct Resolved {
    pub guards: Arc<GuardSet>,
    /// `{"version", "digest", "staged"}` of the document deciding; `None` under the file.
    pub version: Option<Value>,
    /// A staged version evaluated beside, without enforcement.
    pub shadow: Option<(Value, Arc<GuardSet>)>,
    /// The tenant's documents failed to load: refuse.
    pub invalid: Option<String>,
}

fn version_json(v: &GuardVersion, staged: bool) -> Value {
    json!({"version": v.version, "digest": v.digest, "staged": staged})
}

/// The staging bucket of a run, `0..100`: sticky per tenant and root run.
#[must_use]
pub fn bucket(tenant_id: &str, routing_run_id: &str) -> u8 {
    let digest = sha256_canonical(&json!(["contextos.guard-stage.v1", tenant_id, routing_run_id])).unwrap_or_default();
    let hex = digest.strip_prefix("sha256:").unwrap_or_default();
    let n = u64::from_str_radix(hex.get(..12).unwrap_or("0"), 16).unwrap_or(0);
    u8::try_from(n % 100).unwrap_or(0)
}

/// Which guards decide a call of `routing_run_id`'s run by `agent_id`.
#[must_use]
pub fn resolve(
    base: &Arc<GuardSet>,
    tenant: Option<&TenantGuards>,
    tenant_id: &str,
    routing_run_id: &str,
    agent_id: &str,
) -> Resolved {
    let mut out = Resolved {
        guards: base.clone(),
        version: None,
        shadow: None,
        invalid: None,
    };
    let Some(tenant) = tenant else {
        return out;
    };
    if let Some(reason) = &tenant.invalid {
        out.invalid = Some(reason.clone());
        return out;
    }
    if let Some((version, guards)) = &tenant.active {
        out.guards = guards.clone();
        out.version = Some(version_json(version, false));
    }
    if let Some(staged) = &tenant.staged {
        if staged.shadow {
            out.shadow = Some((version_json(&staged.version, true), staged.guards.clone()));
        } else if staged.agents.contains(agent_id) || bucket(tenant_id, routing_run_id) < staged.percent {
            out.guards = staged.guards.clone();
            out.version = Some(version_json(&staged.version, true));
        }
    }
    out
}

/// Each stateless guard's outcome for one call (`pass`, `observe`, `approval` or
/// `refuse`): what a shadow version and a simulation compare. The loop and
/// repeated-effect guards depend on the run's history and are compared as settings.
#[must_use]
pub fn outcomes(
    set: &GuardSet,
    capability_id: &str,
    manifest_tier: Option<RiskTier>,
    arguments: Option<&Value>,
    now: &str,
) -> BTreeMap<&'static str, &'static str> {
    let mut out = BTreeMap::new();
    let tier = set.risk_tiers.as_ref().map_or("pass", |policy| {
        let check = policy.check(capability_id, manifest_tier);
        match (check.action, policy.enforced()) {
            (TierAction::Allow, _) => "pass",
            (_, false) => "observe",
            (TierAction::Refuse, true) => "refuse",
            (TierAction::Approval, true) => "approval",
        }
    });
    out.insert("risk_tiers", tier);
    let window = match change_windows::applying(&set.change_windows, capability_id, now).first() {
        None => "pass",
        Some(w) if w.observe => "observe",
        Some(w) if w.action == WindowAction::Refuse => "refuse",
        Some(_) => "approval",
    };
    out.insert("change_windows", window);
    if let Some(arguments) = arguments {
        let environment = match set.environments.as_ref() {
            Some(policy) if policy.check(capability_id, arguments).is_some() => {
                if policy.enforced() {
                    "refuse"
                } else {
                    "observe"
                }
            }
            _ => "pass",
        };
        out.insert("environments", environment);
        let secrets = match set.secret_scan.arguments {
            ArgumentScan::Off => "pass",
            _ if content_scan::scan(arguments).is_empty() => "pass",
            ArgumentScan::Observe => "observe",
            ArgumentScan::Block => "refuse",
        };
        out.insert("secret_scan", secrets);
    }
    out
}

/// Where two guard outcome maps differ: `[{"guard", "active", "candidate"}]`.
#[must_use]
pub fn differences(
    active: &BTreeMap<&'static str, &'static str>,
    candidate: &BTreeMap<&'static str, &'static str>,
) -> Vec<Value> {
    active
        .iter()
        .filter(|(guard, outcome)| candidate.get(*guard).is_some_and(|c| c != *outcome))
        .map(|(guard, outcome)| json!({"guard": guard, "active": outcome, "candidate": candidate[guard]}))
        .collect()
}

/// The runtime guards' part of the policy reference a run pins (see [`crate::guard_policy`]).
pub(crate) fn policy_json(set: &GuardSet) -> Value {
    json!({
        "risk_tiers": set.risk_tiers,
        "change_windows": (!set.change_windows.is_empty()).then_some(&set.change_windows),
    })
}

fn routing_run_id(admission: &RunAdmission) -> &str {
    admission
        .lineage
        .as_ref()
        .map_or(admission.run_id.as_str(), |l| l.root_run_id.as_str())
}

impl<S: DocumentStore + 'static, L: AppendLog + 'static> Gateway<S, L> {
    /// The tenants' loaded guard documents, for the server's reload to keep current.
    #[must_use]
    pub fn guard_documents(&self) -> &GuardDocuments {
        &self.guard_documents
    }

    /// The configuration file's guards.
    #[must_use]
    pub fn base_guards(&self) -> Arc<GuardSet> {
        self.guards.clone()
    }

    /// The guards deciding `admission`'s calls now.
    #[must_use]
    pub fn resolve_guards(&self, admission: &RunAdmission) -> Resolved {
        resolve(
            &self.guards,
            self.guard_documents.get(&admission.tenant_id).as_deref(),
            &admission.tenant_id,
            routing_run_id(admission),
            admission.actor["principal_id"].as_str().unwrap_or_default(),
        )
    }

    /// Why `tenant_id`'s guard documents could not be loaded, if they could not.
    #[must_use]
    pub fn guard_document_refusal(&self, tenant_id: &str) -> Option<String> {
        self.guard_documents.get(tenant_id).and_then(|t| t.invalid.clone())
    }

    /// Compares a shadow version's outcomes with the deciding guards' for this call
    /// and audits any difference (`guard_shadow_diff`); decides nothing.
    pub(crate) async fn shadow_guards(
        &self,
        p: &mut Pipeline<'_>,
        manifest: &CapabilityManifest,
        arguments: &Value,
        now: &str,
    ) -> Result<(), GatewayError> {
        let Some((candidate_version, candidate)) = p.guards.shadow.clone() else {
            return Ok(());
        };
        let id = &manifest.capability_id;
        let active = outcomes(&p.guards.guards, id, manifest.risk_tier, Some(arguments), now);
        let staged = outcomes(&candidate, id, manifest.risk_tier, Some(arguments), now);
        let mut changed = differences(&active, &staged);
        for (guard, a, c) in [
            (
                "identical_tool_calls",
                json!(p.guards.guards.loop_limit),
                json!(candidate.loop_limit),
            ),
            (
                "refuse_repeated_effects",
                json!(p.guards.guards.refuse_repeated_effects),
                json!(candidate.refuse_repeated_effects),
            ),
        ] {
            if a != c {
                changed.push(json!({"guard": guard, "active": a, "candidate": c}));
            }
        }
        if changed.is_empty() {
            return Ok(());
        }
        let body = json!({"run_id": p.admission.run_id, "tool_call_id": p.envelope["tool_call_id"],
            "capability_id": id, "candidate_version": candidate_version, "differences": changed});
        self.record(p, "guard_shadow_diff", body, now).await
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn tiers(v: Value) -> TierPolicy {
        serde_json::from_value(v).unwrap()
    }

    fn version(n: u64) -> GuardVersion {
        GuardVersion {
            version: n,
            digest: format!("sha256:{n}"),
        }
    }

    #[test]
    fn without_documents_the_file_decides() {
        let base = Arc::new(GuardSet {
            loop_limit: Some(5),
            ..GuardSet::default()
        });
        let r = resolve(&base, None, "t", "run", "agent");
        assert_eq!(r.guards.loop_limit, Some(5));
        assert!(r.version.is_none() && r.shadow.is_none() && r.invalid.is_none());
    }

    #[test]
    fn active_staged_cohort_and_shadow_resolve() {
        let base = Arc::new(GuardSet::default());
        let active = Arc::new(GuardSet {
            loop_limit: Some(3),
            ..GuardSet::default()
        });
        let staged = Arc::new(GuardSet {
            loop_limit: Some(1),
            ..GuardSet::default()
        });
        let mut tenant = TenantGuards {
            active: Some((version(2), active)),
            staged: Some(Staging {
                version: version(3),
                guards: staged,
                percent: 0,
                agents: BTreeSet::from(["agt_canary".to_owned()]),
                shadow: false,
            }),
            invalid: None,
        };
        let r = resolve(&base, Some(&tenant), "t", "run", "agt_other");
        assert_eq!(
            (r.guards.loop_limit, r.version.unwrap()["version"].clone()),
            (Some(3), json!(2))
        );
        let r = resolve(&base, Some(&tenant), "t", "run", "agt_canary");
        assert_eq!(r.guards.loop_limit, Some(1));
        assert_eq!(r.version.unwrap()["staged"], true);
        tenant.staged.as_mut().unwrap().percent = 100;
        assert_eq!(
            resolve(&base, Some(&tenant), "t", "run", "x").guards.loop_limit,
            Some(1)
        );
        tenant.staged.as_mut().unwrap().shadow = true;
        let r = resolve(&base, Some(&tenant), "t", "run", "agt_canary");
        assert_eq!(r.guards.loop_limit, Some(3), "shadow never decides");
        assert_eq!(r.shadow.unwrap().0["version"], 3);
        tenant.invalid = Some("bad".into());
        assert_eq!(
            resolve(&base, Some(&tenant), "t", "run", "x").invalid.as_deref(),
            Some("bad")
        );
    }

    #[test]
    fn the_cohort_is_sticky_and_roughly_proportional() {
        assert_eq!(bucket("t", "run_1"), bucket("t", "run_1"));
        let below = (0..1000).filter(|i| bucket("t", &format!("run_{i}")) < 30).count();
        assert!((200..400).contains(&below), "{below}");
    }

    #[test]
    fn outcomes_name_what_each_guard_would_do() {
        let set = GuardSet {
            risk_tiers: Some(tiers(
                json!({"capabilities": {"pay.refund": "prohibited", "orders.lookup": "low"}}),
            )),
            secret_scan: content_scan::SecretScan {
                arguments: ArgumentScan::Block,
                results: false,
            },
            ..GuardSet::default()
        };
        let o = outcomes(
            &set,
            "pay.refund",
            None,
            Some(&json!({"note": "ok"})),
            "2026-12-21T10:00:00Z",
        );
        assert_eq!(o["risk_tiers"], "refuse");
        assert_eq!(o["change_windows"], "pass");
        assert_eq!(o["secret_scan"], "pass");
        let low = outcomes(&set, "orders.lookup", None, None, "2026-12-21T10:00:00Z");
        assert_eq!(low["risk_tiers"], "pass");
        assert!(!low.contains_key("secret_scan"), "arguments unknown: not compared");
        let off = outcomes(&GuardSet::default(), "pay.refund", None, None, "2026-12-21T10:00:00Z");
        let changed = differences(&off, &o);
        assert_eq!(
            changed,
            vec![json!({"guard": "risk_tiers", "active": "pass", "candidate": "refuse"})]
        );
    }
}
