//! Configuration review: the running configuration and dry-run validation of a
//! proposed one (`config` scope).
//!
//! The server never rewrites its own configuration: the file is code, reviewed and
//! deployed like code. What the server adds is the review input a pull request lacks:
//! a proposed file is checked by the same parser and checks the server starts with,
//! and diffed against the running configuration with every effective change classified
//! as tightening, loosening or neutral, so CI can require approval of any loosening.
//!
//! The file holds no secrets by design (keys are hashes, credentials are environment
//! variable names), so holders of `config` see it whole. `config` is a
//! deployment-administration scope: grant it only to the deployment's operators.

use std::collections::BTreeMap;

use contextos_contract::canonical::sha256_text;
use serde::Deserialize;
use serde_json::{Value, json};

use crate::config::{Config, Mode};

mod classify;
use classify::classify;

/// Largest configuration text accepted for validation or proposal.
pub const MAX_TEXT_BYTES: usize = 256 * 1024;

/// The configuration this replica runs.
#[derive(Debug, Clone)]
pub struct Running {
    pub source: String,
    pub digest: String,
    pub effective: Value,
    pub findings: Vec<Finding>,
}

impl Running {
    pub fn of(config: &Config) -> Self {
        Self {
            source: config.source.clone(),
            digest: digest(&config.source),
            effective: effective(config),
            findings: findings(config),
        }
    }
}

/// `sha256:<hex>` of the exact configuration text.
pub fn digest(text: &str) -> String {
    sha256_text(text)
}

/// The configuration with every default and mode-dependent value resolved.
pub fn effective(config: &Config) -> Value {
    let mut value = serde_json::to_value(config).unwrap_or(Value::Null);
    let guards = &mut value["guards"];
    guards["required_release_refs"] = json!(config.required_release_refs());
    guards["require_user_role"] = json!(config.require_user_role());
    guards["evidence"] = json!(crate::evidence_admission::mode(config));
    guards["completion_requires_scores"] = config.completion_score_floors().map_or(
        json!(false),
        |f| json!({"policy_floor": f.policy_floor, "safety_floor": f.safety_floor}),
    );
    guards["trust_supplied_memory"] =
        json!(config.server.mode == Mode::Development || config.guards.trust_supplied_memory);
    value
}

/// A posture observation about a configuration.
#[derive(Debug, Clone, serde::Serialize)]
pub struct Finding {
    pub severity: &'static str,
    pub message: String,
}

fn finding(severity: &'static str, message: impl Into<String>) -> Finding {
    Finding {
        severity,
        message: message.into(),
    }
}

/// Settings that weaken a production deployment, by the production checklist.
pub fn findings(config: &Config) -> Vec<Finding> {
    let mut out = Vec::new();
    if config.server.mode == Mode::Development {
        out.push(finding(
            "warning",
            "development mode: loopback HTTP, trusted supplied memory and relaxed guards; never use with real tenants",
        ));
        return out;
    }
    if matches!(config.store, crate::config::StoreConfig::Memory) {
        out.push(finding(
            "critical",
            "in-memory store: state and audit are lost on restart",
        ));
    }
    if config.audit.kms.is_none() {
        out.push(finding(
            "warning",
            "the audit signing key is held in the process; sign with [audit.kms]",
        ));
    }
    if config.completion_score_floors().is_none() {
        out.push(finding(
            "warning",
            "completion_requires_scores is off: runs complete without independent scores",
        ));
    }
    if config.required_release_refs().is_empty() {
        out.push(finding(
            "warning",
            "required_release_refs = []: decisions do not record their model and evaluators",
        ));
    }
    if !config.require_user_role() {
        out.push(finding("warning", "require_user_role is off"));
    }
    if !config.guards.require_tool_schemas {
        out.push(finding(
            "notice",
            "require_tool_schemas is off: some tool results may not be shape-checked",
        ));
    }
    if !config.guards.require_task_authorization {
        out.push(finding(
            "notice",
            "require_task_authorization is off: effects are bounded by broker grants, not by what the principal asked",
        ));
    }
    if config.guards.trust_supplied_memory {
        out.push(finding(
            "warning",
            "trust_supplied_memory admits recalled memory nothing verified",
        ));
    }
    if !config.guards.refuse_repeated_effects {
        out.push(finding("warning", "the repeated-effect guard is off"));
    }
    if config.guards.identical_tool_calls == 0 {
        out.push(finding("warning", "the loop guard is off"));
    }
    if let Some(p) = &config.providers {
        if p.data_flow.is_none() {
            out.push(finding(
                "notice",
                "no data-flow provider: data permissions are not checked per effect",
            ));
        }
        if p.boundary.is_none() {
            out.push(finding("notice", "no execution-boundary controller"));
        }
    }
    if config.retention.run_content_days.is_none() {
        out.push(finding(
            "notice",
            "no retention: personal content is kept until an operator erases it",
        ));
    }
    out
}

/// One difference between two effective configurations.
#[derive(Debug, Clone, PartialEq, serde::Serialize)]
pub struct Change {
    pub path: String,
    pub from: Value,
    pub to: Value,
    /// `tightens`, `loosens` or `changes`.
    pub effect: &'static str,
    pub note: Option<&'static str>,
}

/// Identity of an element in a keyed array, so a reordered list is not a change.
fn element_key(path: &str, item: &Value) -> Option<String> {
    let field = match path {
        "api_keys" => {
            return Some(format!(
                "{}/{}",
                item["tenant_id"].as_str()?,
                item["principal_id"].as_str()?
            ));
        }
        "adapters" => "id",
        "guarantees" => "id",
        "oidc" => "issuer",
        "limits.tenants" => "tenant_id",
        "result_schemas" => "ref",
        "audit.retired_keys" => "kid",
        _ if path.starts_with("conformance.") => "principal_id",
        _ => return None,
    };
    item[field].as_str().map(str::to_owned)
}

/// Differences from `base` to `next`, leaf by leaf; keyed arrays element by element,
/// other arrays as sets.
pub fn diff(base: &Value, next: &Value) -> Vec<Change> {
    let mut out = Vec::new();
    walk("", base, next, &mut out);
    out
}

fn join(path: &str, key: &str) -> String {
    if path.is_empty() {
        key.to_owned()
    } else {
        format!("{path}.{key}")
    }
}

fn push(out: &mut Vec<Change>, path: String, from: &Value, to: &Value) {
    let (effect, note) = classify(&path, from, to);
    out.push(Change {
        path,
        from: from.clone(),
        to: to.clone(),
        effect,
        note,
    });
}

fn walk(path: &str, base: &Value, next: &Value, out: &mut Vec<Change>) {
    if base == next {
        return;
    }
    match (base, next) {
        (Value::Object(a), Value::Object(b)) => {
            let keys: std::collections::BTreeSet<&String> = a.keys().chain(b.keys()).collect();
            for key in keys {
                walk(
                    &join(path, key),
                    a.get(key).unwrap_or(&Value::Null),
                    b.get(key).unwrap_or(&Value::Null),
                    out,
                );
            }
        }
        (Value::Array(a), Value::Array(b)) => {
            let keyed = |items: &Vec<Value>| -> Option<BTreeMap<String, Value>> {
                items.iter().map(|i| Some((element_key(path, i)?, i.clone()))).collect()
            };
            if let (Some(ka), Some(kb)) = (keyed(a), keyed(b)) {
                let keys: std::collections::BTreeSet<&String> = ka.keys().chain(kb.keys()).collect();
                for key in keys {
                    walk(
                        &format!("{path}[{key}]"),
                        ka.get(key).unwrap_or(&Value::Null),
                        kb.get(key).unwrap_or(&Value::Null),
                        out,
                    );
                }
            } else {
                let added: Vec<Value> = b.iter().filter(|v| !a.contains(v)).cloned().collect();
                let removed: Vec<Value> = a.iter().filter(|v| !b.contains(v)).cloned().collect();
                if !added.is_empty() || !removed.is_empty() {
                    push(out, path.to_owned(), &json!(removed), &json!(added));
                }
            }
        }
        _ => push(out, path.to_owned(), base, next),
    }
}

/// The result of validating a proposed configuration against the running one.
pub fn review(running: &Running, text: &str) -> Value {
    if text.len() > MAX_TEXT_BYTES {
        return json!({"valid": false, "errors": [format!("the configuration exceeds {MAX_TEXT_BYTES} bytes")]});
    }
    match Config::parse(text) {
        Err(e) => json!({"valid": false, "errors": [e.to_string()], "digest": digest(text)}),
        Ok(config) => {
            let effective = effective(&config);
            let changes = diff(&running.effective, &effective);
            let loosening: Vec<&str> = changes
                .iter()
                .filter(|c| c.effect == "loosens")
                .map(|c| c.path.as_str())
                .collect();
            json!({
                "valid": true,
                "errors": [],
                "digest": digest(text),
                "base_digest": running.digest,
                "identical": digest(text) == running.digest,
                "effective": effective,
                "changes": changes,
                "loosening": loosening,
                "findings": findings(&config),
                "notes": ["Files the configuration names (packs, capabilities, result schemas) and environment variables are checked when a server starts with it."],
            })
        }
    }
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ValidateBody {
    pub toml: String,
}

#[cfg(test)]
mod tests;
