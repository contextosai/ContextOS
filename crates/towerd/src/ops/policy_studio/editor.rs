//! A single vocabulary for the visual editor, model and effective policy review.
//! Only scalar choices are editable here. Paths, credentials, trust and arbitrary
//! TOML never enter the model's context or its output language.

use std::collections::BTreeSet;

use contextos_endpoint::policy::Policy;
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use toml_edit::{DocumentMut, Item, Table};

use super::super::endpoint_policies::MAX_DRAFT;
use crate::api::ApiError;

#[derive(Deserialize, Serialize, Debug)]
#[serde(deny_unknown_fields)]
pub(super) struct Edit {
    pub key: String,
    pub value: String,
}

// Values are ordered from least to most restrictive where comparable.
const VERDICT: &[&str] = &["allow", "ask", "deny"];
const READ: &[&str] = &["allow", "redact", "ask", "deny"];

pub(super) const CONTROLS: &[(&str, &str, &[&str])] = &[
    ("mode", "Policy mode", &["shadow", "enforce"]),
    (
        "profile",
        "Deployment profile",
        &["individual", "managed", "high_assurance"],
    ),
    ("privacy.capture", "Local session capture", &["redacted", "metadata"]),
    (
        "approvals.require_signed",
        "Require signed approvals",
        &["false", "true"],
    ),
    ("git.push_protected", "Push to protected branches", VERDICT),
    ("git.rewrite_protected", "Rewrite protected history", VERDICT),
    ("git.rewrite_other", "Rewrite other branches", VERDICT),
    ("git.skip_hooks", "Bypass Git hooks", VERDICT),
    ("git.discard_work", "Discard local changes", VERDICT),
    ("network.unknown_upload", "Upload to unapproved hosts", VERDICT),
    ("network.secret_egress", "Send secrets to uncleared hosts", VERDICT),
    ("files.sensitive_reads", "Read credential files", READ),
    ("secrets.in_arguments", "Secrets in tool arguments", READ),
    ("secrets.into_files", "Write secrets to files", VERDICT),
    ("mcp.unpinned", "Call unpinned MCP servers", VERDICT),
    ("mcp.drift", "Call changed MCP servers", VERDICT),
    ("rules.write_outside_roots", "Write outside approved folders", VERDICT),
    ("rules.delete_outside_roots", "Delete outside approved folders", VERDICT),
    ("rules.write_protected", "Write to protected files", VERDICT),
    ("rules.execute_downloaded", "Run downloaded code", VERDICT),
    ("rules.dynamic_code", "Run dynamic code", VERDICT),
    ("rules.privilege_escalation", "Elevate privileges", VERDICT),
    ("rules.remote_shell", "Open a remote shell", VERDICT),
    ("rules.publish", "Publish packages", VERDICT),
    ("rules.dump_environment", "Print environment variables", VERDICT),
    ("rules.endpoint_admin", "Change endpoint controls", VERDICT),
    ("rules.unknown_environment", "Change an unknown environment", VERDICT),
    ("rules.cloud_destroy", "Destroy cloud resources", VERDICT),
    ("rules.unresolved_consequential", "Act on unresolved targets", VERDICT),
    ("rules.untrusted_effects", "Act after untrusted input", VERDICT),
    ("rules.tainted_egress", "Send data after sensitive reads", VERDICT),
    ("rules.unknown_outcome", "Repeat an unresolved operation", VERDICT),
    ("rules.opaque_script", "Run scripts the hook cannot inspect", VERDICT),
];

pub(super) fn parse(text: &str) -> Result<Policy, ApiError> {
    if text.len() > MAX_DRAFT || text.trim().is_empty() {
        return Err(ApiError::bad("Enter a policy up to 64 KiB."));
    }
    Policy::parse(text).map_err(|e| ApiError::bad(format!("Check the endpoint policy. {e}")))
}

pub(super) fn apply(text: &str, edits: &[Edit]) -> Result<String, ApiError> {
    if edits.is_empty() {
        return Ok(text.to_owned());
    }
    let mut doc = text.parse::<DocumentMut>().map_err(|e| ApiError::bad(e.to_string()))?;
    let mut seen = BTreeSet::new();
    for edit in edits {
        if !seen.insert(&edit.key)
            || !CONTROLS
                .iter()
                .any(|(k, _, choices)| *k == edit.key && choices.contains(&edit.value.as_str()))
        {
            return Err(ApiError::bad(
                "Unknown, conflicting or invalid policy choice. Refine the request.",
            ));
        }
        let (table, key) = if let Some((section, key)) = edit.key.split_once('.') {
            let item = doc.entry(section).or_insert(Item::Table(Table::new()));
            let table = item
                .as_table_like_mut()
                .ok_or_else(|| ApiError::bad("Expected a policy table."))?;
            (table, key)
        } else {
            (doc.as_table_mut() as &mut dyn toml_edit::TableLike, edit.key.as_str())
        };
        let mut value = match edit.value.as_str() {
            "true" => toml_edit::value(true),
            "false" => toml_edit::value(false),
            s => toml_edit::value(s),
        };
        if let (Some(old), Some(new)) = (table.get(key).and_then(Item::as_value), value.as_value_mut()) {
            *new.decor_mut() = old.decor().clone();
        }
        table.insert(key, value);
    }
    let candidate = doc.to_string();
    parse(&candidate)?;
    Ok(candidate)
}

fn effective(policy: &Policy) -> Value {
    let mut data = json!(policy);
    data["profile"] = json!(policy.profile);
    data["rules"]["opaque_script"] = json!(policy.opaque_script());
    data
}

fn setting(data: &Value, key: &str) -> String {
    let value = key.split('.').fold(data, |v, k| &v[k]);
    value.as_str().map_or_else(|| value.to_string(), str::to_owned)
}

pub(super) fn controls(policy: &Policy) -> Value {
    let data = effective(policy);
    Value::Array(CONTROLS.iter().map(|(key, label, options)| {
        json!({"key":key, "label":label, "options":options, "value":setting(&data,key)})
    }).collect())
}

pub(super) fn review(base: &Policy, policy: &Policy, text: &str) -> Value {
    let before = effective(base);
    let after = effective(policy);
    let mut changes = Vec::new();
    let mut warnings = Vec::new();
    for &(key, label, options) in CONTROLS {
        let from = setting(&before, key);
        let to = setting(&after, key);
        if from == to {
            continue;
        }
        let rank = |s: &str| options.iter().position(|&x| x == s);
        changes.push(json!({"key":key,"label":label,"from":from,"to":to,"relaxed":rank(&to)<rank(&from)}));
    }
    if after["mode"] == "shadow" {
        warnings.push("Shadow mode records decisions. It will not block calls or ask for approval.");
    } else if before["mode"] != after["mode"] {
        warnings.push("Enforcement can interrupt work. Start with a small rollout and review device reports.");
    }
    if after["profile"] == "high_assurance" {
        warnings.push("High assurance requires a configured executor for consequential commands.");
    }
    if policy.approvals.require_signed {
        warnings.push("Check that devices trust the approval keys before requiring signatures.");
    }
    if policy.id.trim().is_empty() {
        warnings.push("This policy has no ID. Add one in the source to identify the signed release.");
    }
    // Catch changes outside the guided vocabulary without exposing values in summaries.
    let fields = |v: &Value| {
        v.as_object()
            .into_iter()
            .flatten()
            .map(|(k, _)| k.clone())
            .collect::<BTreeSet<_>>()
    };
    let mut other = Vec::new();
    for k in fields(&before).union(&fields(&after)) {
        if before[k] == after[k] || CONTROLS.iter().any(|(key, _, _)| key == k) {
            continue;
        }
        if before[k].is_object() && after[k].is_object() {
            for sub in fields(&before[k]).union(&fields(&after[k])) {
                let path = format!("{k}.{sub}");
                if before[k][sub] != after[k][sub] && !CONTROLS.iter().any(|(key, _, _)| *key == path) {
                    other.push(path);
                }
            }
        } else {
            other.push(k.clone());
        }
    }
    ok_review(text, policy, changes, other, warnings)
}

fn ok_review(text: &str, policy: &Policy, changes: Vec<Value>, other: Vec<String>, warnings: Vec<&str>) -> Value {
    json!({"text":text, "policy_id":policy.id, "policy_digest":policy.digest(), "mode":policy.mode,
        "profile":policy.profile, "controls":controls(policy), "changes":changes,
        "other_changes":other, "warnings":warnings})
}

#[cfg(test)]
mod tests {
    use super::*;

    fn edit(key: &str, value: &str) -> Edit {
        Edit {
            key: key.into(),
            value: value.into(),
        }
    }

    #[test]
    fn every_option_round_trips_and_defaults_are_real() {
        let base = parse("mode = 'shadow'").unwrap();
        for &(key, _, choices) in CONTROLS {
            assert!(choices.contains(&setting(&effective(&base), key).as_str()), "{key}");
            for option in choices {
                let text = apply("mode = 'shadow'", &[edit(key, option)]).unwrap();
                assert_eq!(setting(&effective(&parse(&text).unwrap()), key), *option);
            }
        }
    }

    #[test]
    fn preserves_unrelated_content_and_reports_weakening() {
        let src = "# team\nmode = 'shadow'\n[git]\npush_protected = 'deny' # retain\nprotected_branches = ['stable']\n";
        let out = apply(src, &[edit("git.push_protected", "ask")]).unwrap();
        assert!(out.contains("# retain") && out.contains("['stable']") && out.contains("# team"));
        let result = review(&parse(src).unwrap(), &parse(&out).unwrap(), &out);
        assert_eq!(result["changes"][0]["relaxed"], true);
        assert_eq!(result["other_changes"], json!([]));
        assert!(apply(src, &[edit("rules.publish", "allow"), edit("rules.publish", "deny")]).is_err());
        assert!(apply(src, &[edit("network.allowed_hosts", "allow")]).is_err());
        assert!(apply(src, &[edit("rules.publish", "redact")]).is_err());
    }
}
