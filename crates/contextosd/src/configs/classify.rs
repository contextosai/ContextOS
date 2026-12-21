//! Whether a configuration change weakens or strengthens the deployment.

use serde_json::{Value, json};

fn number(v: &Value) -> Option<f64> {
    v.as_f64()
}

/// Whether a change weakens the deployment's governance or security (`loosens`),
/// strengthens it (`tightens`), or is neither by itself (`changes`). Arrays compared
/// as sets report removed items as `from` and added items as `to`.
pub(super) fn classify(path: &str, from: &Value, to: &Value) -> (&'static str, Option<&'static str>) {
    let added = !to.is_null() && to.as_array().is_none_or(|a| !a.is_empty());
    let removed = !from.is_null() && from.as_array().is_none_or(|a| !a.is_empty());
    let more = || match (number(from), number(to)) {
        (Some(a), Some(b)) => Some(b > a),
        _ => None,
    };
    let flag = |loosen_when: bool| {
        if to.as_bool() == Some(loosen_when) {
            "loosens"
        } else {
            "tightens"
        }
    };
    let leaf = path.rsplit('.').next().unwrap_or(path);
    if path.starts_with("guarantees[") {
        let note = Some("shared exposure is durable; binding changes require an accounted migration");
        return if leaf == "limit" {
            (if more() == Some(false) { "tightens" } else { "loosens" }, note)
        } else if from.is_null() {
            ("tightens", note)
        } else {
            ("loosens", note)
        };
    }
    match path {
        "server.mode" => (
            if to == "development" { "loosens" } else { "tightens" },
            Some("development mode relaxes guards and allows loopback HTTP"),
        ),
        "guards.refuse_repeated_effects"
        | "guards.require_user_role"
        | "guards.require_tool_schemas"
        | "guards.require_task_authorization" => (flag(false), None),
        "guards.evaluator_calibration"
        | "guards.evaluator_calibration.min_tpr"
        | "guards.evaluator_calibration.min_tnr"
        | "guards.evaluator_calibration.min_per_class" => {
            if to.is_null() || more() == Some(false) {
                ("loosens", Some("scores may come from less validated evaluators"))
            } else {
                ("tightens", None)
            }
        }
        "guards.risk_tiers" | "guards.environments" => {
            if to.is_null() {
                ("loosens", Some("a runtime guard is switched off"))
            } else if from.is_null() {
                ("tightens", None)
            } else {
                ("changes", Some("review what the guard now allows"))
            }
        }
        "guards.change_windows" => (
            if removed { "loosens" } else { "tightens" },
            Some("freezes and windows when calls are refused or need approval"),
        ),
        "guards.secret_scan.arguments" | "guards.secret_scan.results" => {
            let rank = |v: &Value| match v.as_str() {
                Some("block" | "redact") => 2,
                Some("observe") => 1,
                _ => 0,
            };
            (if rank(to) < rank(from) { "loosens" } else { "tightens" }, None)
        }
        _ if path.starts_with("guards.risk_tiers.") || path.starts_with("guards.environments.") => {
            ("changes", Some("review what the guard now allows"))
        }
        "guards.trust_supplied_memory" => (flag(true), Some("unverified recalled memory would be admitted")),
        "guards.identical_tool_calls" => match (from.as_u64(), to.as_u64()) {
            (_, Some(0)) => ("loosens", Some("disables the loop guard")),
            (Some(0), _) => ("tightens", None),
            _ => (if more() == Some(true) { "loosens" } else { "tightens" }, None),
        },
        "guards.model_call_min_tokens" => (if more() == Some(false) { "loosens" } else { "tightens" }, None),
        "guards.required_release_refs" => (
            if removed { "loosens" } else { "tightens" },
            Some("decisions record which model and evaluators produced them"),
        ),
        "guards.completion_requires_scores"
        | "guards.completion_requires_scores.policy_floor"
        | "guards.completion_requires_scores.safety_floor" => {
            if to == &json!(false) || to.is_null() || more() == Some(false) {
                (
                    "loosens",
                    Some("runs may complete with weaker or no independent scores"),
                )
            } else {
                ("tightens", None)
            }
        }
        "server.max_body_bytes" | "server.request_timeout_ms" | "server.drain_timeout_ms" => {
            (if more() == Some(true) { "loosens" } else { "tightens" }, None)
        }
        "retention.run_content_days" => {
            if to.is_null() || more() == Some(true) {
                ("loosens", Some("personal content is kept longer"))
            } else {
                ("tightens", None)
            }
        }
        "audit.kms" => (
            if to.is_null() { "loosens" } else { "tightens" },
            Some("where the audit signing key is held"),
        ),
        "audit.key_id" => (
            "changes",
            Some("a new signing key: list the old one in [[audit.retired_keys]]"),
        ),
        "store" | "store.kind" => ("changes", Some("a different store does not carry state or audit over")),
        _ if path.starts_with("api_keys") => {
            if matches!(leaf, "scopes" | "roles" | "deployment_roles") {
                (
                    if added { "loosens" } else { "tightens" },
                    Some("scopes granted to a principal"),
                )
            } else if from.is_null() {
                ("loosens", Some("a new credential"))
            } else if to.is_null() {
                ("tightens", Some("a credential removed"))
            } else {
                ("changes", Some("a credential replaced"))
            }
        }
        _ if path.starts_with("oidc") => {
            if from.is_null() || (leaf == "tenants" && added) {
                ("loosens", Some("an issuer may assert identities for more tenants"))
            } else if to.is_null() {
                ("tightens", None)
            } else {
                ("changes", None)
            }
        }
        _ if path.starts_with("conformance.") => (
            if from.is_null() { "loosens" } else { "changes" },
            Some("whose conformance reports and evidence this deployment trusts"),
        ),
        _ if path.starts_with("providers.") => {
            if to.is_null() && !from.is_null() {
                ("loosens", Some("a fact or governance service is no longer consulted"))
            } else if from.is_null() {
                ("tightens", None)
            } else {
                (
                    "changes",
                    Some("a fact service endpoint changed: review where decisions come from"),
                )
            }
        }
        _ if path.starts_with("adapters") => {
            if from.is_null() {
                ("loosens", Some("a new effect surface"))
            } else if to.is_null() {
                ("tightens", None)
            } else {
                ("changes", Some("an adapter changed: review where effects are sent"))
            }
        }
        "capabilities" | "packs" => (
            if added { "loosens" } else { "tightens" },
            Some("capabilities and packs pinned at startup"),
        ),
        _ if path.starts_with("audit_sinks") => (
            if from.is_null() { "loosens" } else { "changes" },
            Some("where audit entries are exported and which payload fields are masked"),
        ),
        "pack_dirs" => (
            if added { "loosens" } else { "tightens" },
            Some("pack directories: new pack versions placed there load while the server runs"),
        ),
        "retired_capabilities" => ("changes", Some("replaced versions, for their operations only")),
        _ if path.starts_with("limits") => match more() {
            Some(true) => ("loosens", Some("higher limits admit more load")),
            Some(false) => ("tightens", None),
            None => ("changes", None),
        },
        _ => ("changes", None),
    }
}
