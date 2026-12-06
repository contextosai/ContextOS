//! Coverage: which agents on this machine are actually behind the boundary.
//!
//! A detection rate means nothing for a route that is not intercepted. This report
//! reads the agent's own settings to say, per integration, whether every event and
//! tool is hooked, whether the hooks are managed (a user cannot remove them) and
//! what else could switch them off. Agents found on `PATH` without an integration
//! are listed as `unsupported`: discovery is a `PATH` scan and is not complete.

use std::path::{Path, PathBuf};

use serde::{Deserialize, Serialize};
use serde_json::Value;

use crate::hook::{EVENTS, is_ours};

/// An integration's protection posture, best first (Tower reports the worst).
/// See [`crate::posture`] for the prerequisites of each.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Status {
    /// Protected, and every shell command runs through the executor under a
    /// confinement tried on this machine.
    ConfinedExecutionVerified,
    /// Every prerequisite passed, the enforcement probe included.
    Protected,
    /// Hooked and enforcing, with a prerequisite failed or unverified (user-scope
    /// hooks, a missing tool, fail-open, an outdated agent, no recent probe).
    #[serde(alias = "partial")]
    PartiallyProtected,
    /// Hooked, with the policy in shadow mode: decisions are recorded, not enforced.
    ObservationOnly,
    /// Hooked, but the hooks are disabled, the policy invalid or expired, the state
    /// directory unwritable, the probe failed or a configured confinement broken.
    Degraded,
    /// No pre-tool hook: actions are not seen.
    #[serde(alias = "unprotected")]
    NotInstalled,
    /// Installed, with no ContextOS integration.
    Unsupported,
}

#[derive(Debug, Clone, Serialize)]
pub struct EventCoverage {
    pub event: String,
    pub scope: Option<String>,
}

#[derive(Debug, Clone, Serialize)]
pub struct Integration {
    pub agent: String,
    pub route: String,
    pub status: Status,
    /// Each event and the settings scope that hooks it (`managed`, `user`,
    /// `project`, `local`), or none.
    pub events: Vec<EventCoverage>,
    /// Each prerequisite of protection, with its state (see [`crate::posture`]).
    pub checks: Vec<crate::posture::Check>,
    pub notes: Vec<String>,
}

/// The settings files Claude Code reads, most authoritative first.
#[must_use]
pub fn settings_files(home: Option<&Path>, project: Option<&Path>) -> Vec<(&'static str, PathBuf)> {
    let managed = if cfg!(target_os = "macos") {
        PathBuf::from("/Library/Application Support/ClaudeCode/managed-settings.json")
    } else {
        PathBuf::from("/etc/claude-code/managed-settings.json")
    };
    let mut files = vec![("managed", managed)];
    if let Some(project) = project {
        files.push(("local", project.join(".claude/settings.local.json")));
        files.push(("project", project.join(".claude/settings.json")));
    }
    if let Some(home) = home {
        files.push(("user", home.join(".claude/settings.json")));
    }
    files
}

/// Whether every one of our `PreToolUse` handlers blocks the call when it fails.
fn blocks_on_failure(files: &[(&str, Option<Value>)]) -> bool {
    let handlers: Vec<&Value> = files
        .iter()
        .filter_map(|(_, doc)| doc.as_ref()?.get("hooks")?.get("PreToolUse")?.as_array())
        .flatten()
        .filter_map(|g| g.get("hooks").and_then(Value::as_array))
        .flatten()
        .filter(|h| is_ours(h))
        .collect();
    !handlers.is_empty()
        && handlers
            .iter()
            .all(|h| h.get("onFailure").and_then(Value::as_str) == Some("block"))
}

fn hooked(settings: &Value, event: &str) -> (bool, bool) {
    let Some(groups) = settings
        .get("hooks")
        .and_then(|h| h.get(event))
        .and_then(Value::as_array)
    else {
        return (false, false);
    };
    let mut present = false;
    let mut all_tools = false;
    for group in groups {
        let ours = group
            .get("hooks")
            .and_then(Value::as_array)
            .is_some_and(|hs| hs.iter().any(is_ours));
        if ours {
            present = true;
            let matcher = group.get("matcher").and_then(Value::as_str).unwrap_or("");
            all_tools |= matcher.is_empty() || matcher == "*" || matcher == ".*";
        }
    }
    (present, all_tools)
}

/// The Claude Code integration's posture, from settings documents by scope and what
/// the endpoint knows of the agent, the policy and itself.
#[must_use]
pub fn claude_code(files: &[(&'static str, Option<Value>)], env: &crate::posture::Environment) -> Integration {
    let mut notes = Vec::new();
    let mut events = Vec::new();
    let mut all_tools = true;
    let managed_only = files.iter().any(|(scope, doc)| {
        *scope == "managed"
            && doc
                .as_ref()
                .and_then(|d| d.get("allowManagedHooksOnly"))
                .and_then(Value::as_bool)
                == Some(true)
    });
    let disabled: Vec<&str> = files
        .iter()
        .filter(|(_, doc)| {
            doc.as_ref()
                .and_then(|d| d.get("disableAllHooks"))
                .and_then(Value::as_bool)
                == Some(true)
        })
        .map(|(scope, _)| *scope)
        .collect();
    for event in EVENTS {
        let scope = files.iter().find_map(|(scope, doc)| {
            let (present, all) = doc.as_ref().map_or((false, false), |d| hooked(d, event));
            if present && (!managed_only || *scope == "managed") {
                if event.contains("ToolUse") && !all {
                    all_tools = false;
                }
                Some((*scope).to_string())
            } else {
                None
            }
        });
        events.push(EventCoverage {
            event: (*event).to_string(),
            scope,
        });
    }
    let scope_of = |e: &str| events.iter().find(|c| c.event == e).and_then(|c| c.scope.clone());
    let pre = scope_of("PreToolUse");
    let post = scope_of("PostToolUse");
    let all_managed = events.iter().all(|c| c.scope.as_deref() == Some("managed"));
    if !disabled.is_empty() {
        notes.push(format!("disableAllHooks is set in {} settings", disabled.join(", ")));
    }
    if !all_tools {
        notes.push("a tool-use hook has a matcher that does not cover every tool".into());
    }
    if pre.is_some() && !all_managed {
        notes.push("hooks are not all in managed settings: a user or a repository can remove or override them".into());
    }
    if pre.is_some() && !managed_only {
        notes.push("allowManagedHooksOnly is not set: other hooks may run alongside ContextOS".into());
    }
    if post.is_none() && pre.is_some() {
        notes.push("no PostToolUse hook: results are not redacted and outcomes are not recorded".into());
    }
    if pre.is_some() && scope_of("PostToolUseFailure").is_none() {
        notes.push("no PostToolUseFailure hook: failed commands are later held as unknown; reinstall".into());
    }
    if pre.is_some() && !blocks_on_failure(files) {
        notes.push(
            "the PreToolUse hook lacks \"onFailure\": \"block\": a hook that crashes or times out lets the \
             tool run; reinstall (honoured from Claude Code 2.1.295)"
                .into(),
        );
    }
    let hooks = crate::posture::Hooks {
        installed: pre.is_some(),
        enabled: disabled.is_empty(),
        managed: all_managed && managed_only,
        all_tools,
        fail_closed: blocks_on_failure(files),
        outcome_events: post.is_some() && scope_of("PostToolUseFailure").is_some(),
    };
    let (status, checks) = crate::posture::assess(hooks, env);
    Integration {
        agent: crate::hook::AGENT.into(),
        route: "hook".into(),
        status,
        events,
        checks,
        notes,
    }
}

/// Coding agents ContextOS has no integration for yet, by executable name.
const OTHER_AGENTS: &[&str] = &[
    "codex",
    "gemini",
    "cursor-agent",
    "aider",
    "goose",
    "opencode",
    "amp",
    "copilot",
];

/// Agents on `PATH` without an integration.
#[must_use]
pub fn unsupported(path: Option<&str>) -> Vec<Integration> {
    let dirs: Vec<PathBuf> = path.map(|p| std::env::split_paths(p).collect()).unwrap_or_default();
    OTHER_AGENTS
        .iter()
        .filter(|name| dirs.iter().any(|d| d.join(name).is_file()))
        .map(|name| Integration {
            agent: (*name).to_string(),
            route: "none".into(),
            status: Status::Unsupported,
            events: Vec::new(),
            checks: Vec::new(),
            notes: vec!["found on PATH; its actions are not seen by ContextOS".into()],
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::hook::settings_block;
    use crate::posture::{Environment, Probe};
    use serde_json::json;

    /// Everything outside the settings verified.
    fn verified() -> Environment {
        Environment {
            agent_version: Some("2.1.337 (Claude Code)".into()),
            enforce: true,
            service: Ok(()),
            probe: Some(Probe {
                at: 10,
                passed: true,
                detail: "denied".into(),
            }),
            now: 20,
            ..Environment::default()
        }
    }

    fn claude_code(files: &[(&'static str, Option<Value>)]) -> Integration {
        super::claude_code(files, &verified())
    }

    fn with_hooks(extra: Value) -> Value {
        let mut doc = json!({"hooks": settings_block("/usr/local/bin/ctx endpoint hook claude-code", 30)});
        if let (Some(d), Some(e)) = (doc.as_object_mut(), extra.as_object()) {
            d.extend(e.clone());
        }
        doc
    }

    #[test]
    fn managed_hooks_with_the_lock_are_protected() {
        let files = [
            ("managed", Some(with_hooks(json!({"allowManagedHooksOnly": true})))),
            ("user", None),
        ];
        assert_eq!(claude_code(&files).status, Status::Protected);
        // Without the failure setting the same managed install is not protected.
        let mut open = with_hooks(json!({"allowManagedHooksOnly": true}));
        for group in open["hooks"]["PreToolUse"].as_array_mut().unwrap() {
            for hook in group["hooks"].as_array_mut().unwrap() {
                hook.as_object_mut().unwrap().remove("onFailure");
            }
        }
        let i = claude_code(&[("managed", Some(open))]);
        assert_eq!(i.status, Status::PartiallyProtected);
        let fail_closed = i.checks.iter().find(|c| c.name == "fail_closed").unwrap();
        assert_eq!(fail_closed.state, crate::posture::CheckState::Failed);
        // Unverified is not passed: no probe, no protection.
        let files = [("managed", Some(with_hooks(json!({"allowManagedHooksOnly": true}))))];
        let unprobed = super::claude_code(
            &files,
            &Environment {
                probe: None,
                ..verified()
            },
        );
        assert_eq!(unprobed.status, Status::PartiallyProtected);
    }

    #[test]
    fn an_install_without_the_failure_hooks_is_reported() {
        let current = claude_code(&[("user", Some(with_hooks(json!({}))))]);
        assert!(
            !current.notes.iter().any(|n| n.contains("reinstall")),
            "{:?}",
            current.notes
        );
        // An install from before PostToolUseFailure and `onFailure`.
        let mut old = with_hooks(json!({}));
        let hooks = old["hooks"].as_object_mut().unwrap();
        hooks.remove("PostToolUseFailure");
        hooks["PreToolUse"][0]["hooks"][0]
            .as_object_mut()
            .unwrap()
            .remove("onFailure");
        let notes = claude_code(&[("user", Some(old))]).notes;
        assert!(notes.iter().any(|n| n.contains("PostToolUseFailure")), "{notes:?}");
        assert!(notes.iter().any(|n| n.contains("onFailure")), "{notes:?}");
    }

    #[test]
    fn user_hooks_are_partial_and_missing_hooks_unprotected() {
        let files = [("managed", None), ("user", Some(with_hooks(json!({}))))];
        let i = claude_code(&files);
        assert_eq!(i.status, Status::PartiallyProtected);
        assert!(i.notes.iter().any(|n| n.contains("managed")));
        let files = [("managed", None), ("user", Some(json!({})))];
        assert_eq!(claude_code(&files).status, Status::NotInstalled);
        let files = [
            ("managed", None),
            ("user", Some(with_hooks(json!({"disableAllHooks": true})))),
        ];
        assert_eq!(claude_code(&files).status, Status::Degraded);
    }

    #[test]
    fn user_hooks_do_not_count_under_the_managed_lock() {
        let files = [
            ("managed", Some(json!({"allowManagedHooksOnly": true}))),
            ("user", Some(with_hooks(json!({})))),
        ];
        assert_eq!(claude_code(&files).status, Status::NotInstalled);
    }

    #[test]
    fn reports_from_older_endpoints_still_read() {
        let old: Status = serde_json::from_value(json!("partial")).unwrap();
        assert_eq!(old, Status::PartiallyProtected);
        let old: Status = serde_json::from_value(json!("unprotected")).unwrap();
        assert_eq!(old, Status::NotInstalled);
    }
}
