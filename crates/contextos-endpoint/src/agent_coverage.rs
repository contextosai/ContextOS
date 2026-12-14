//! Coverage of the Codex and Cursor integrations, from the hook files each agent
//! reads (see [`crate::agents`]). Neither agent blocks a tool when its hook fails or
//! times out, so neither is ever reported better than partially protected.

use std::path::{Path, PathBuf};

use serde_json::Value;

use crate::agents::{CODEX, CURSOR, installed_events};
use crate::coverage::{EventCoverage, Integration, Status};
use crate::policy::Mode;

/// The hook files `agent` reads, most authoritative first, with their scope.
#[must_use]
pub fn hook_files(agent: &str, home: Option<&Path>, project: Option<&Path>) -> Vec<(&'static str, PathBuf)> {
    let mut out = Vec::new();
    let dir = if agent == CODEX { ".codex" } else { ".cursor" };
    if agent == CODEX {
        out.push(("managed", PathBuf::from("/etc/codex/hooks.json")));
    }
    if let Some(home) = home {
        let user = if agent == CODEX {
            std::env::var_os("CODEX_HOME").map_or_else(|| home.join(dir), PathBuf::from)
        } else {
            home.join(dir)
        };
        out.push(("user", user.join("hooks.json")));
    }
    if let Some(project) = project {
        out.push(("project", project.join(dir).join("hooks.json")));
    }
    out
}

/// Events each integration needs before it sees anything an agent does.
fn required(agent: &str) -> &'static [&'static str] {
    if agent == CODEX {
        &["PreToolUse"]
    } else {
        &["beforeShellExecution", "beforeMCPExecution", "beforeReadFile"]
    }
}

/// The posture of `agent`'s integration from its hook files (`None`: absent or
/// unreadable), whether the agent turned hooks off, and the policy mode.
#[must_use]
pub fn assess(agent: &str, files: &[(&'static str, Option<Value>)], hooks_disabled: bool, mode: Mode) -> Integration {
    let mut events: Vec<EventCoverage> = Vec::new();
    let all = if agent == CODEX {
        crate::agents::CODEX_EVENTS
    } else {
        crate::agents::CURSOR_EVENTS
    };
    for event in all {
        let scope = files.iter().find_map(|(scope, doc)| {
            let doc = doc.as_ref()?;
            installed_events(&doc["hooks"], agent)
                .iter()
                .any(|e| e == event)
                .then(|| (*scope).to_owned())
        });
        events.push(EventCoverage {
            event: (*event).to_owned(),
            scope,
        });
    }
    let covered = |e: &str| events.iter().any(|c| c.event == e && c.scope.is_some());
    let mut notes = vec![format!(
        "{agent} runs a tool when its hook fails or times out: never better than partially protected"
    )];
    let status = if !required(agent).iter().all(|e| covered(e)) {
        if events.iter().any(|e| e.scope.is_some()) {
            notes.push(format!("missing hooks: reinstall with `ctx endpoint install {agent}`"));
        }
        Status::NotInstalled
    } else if hooks_disabled {
        notes.push("hooks are turned off in the agent's configuration".into());
        Status::Degraded
    } else if mode == Mode::Shadow {
        Status::ObservationOnly
    } else {
        Status::PartiallyProtected
    };
    if agent == CODEX && !events.iter().any(|e| e.scope.as_deref() == Some("managed")) {
        notes.push("user and project hooks must be trusted in Codex (`/hooks`) and can be removed by the user; managed hooks (/etc/codex/hooks.json with allow_managed_hooks_only) cannot".into());
    }
    if agent == CURSOR {
        notes.push("file edits are seen only after they are made (afterFileEdit)".into());
    }
    Integration {
        agent: agent.to_owned(),
        route: "hook".into(),
        status,
        events,
        checks: Vec::new(),
        notes,
    }
}

/// Whether Codex's `config.toml` turns hooks off (`[features] hooks = false`).
#[must_use]
pub fn codex_hooks_disabled(config: &str) -> bool {
    toml::from_str::<toml::Value>(config)
        .ok()
        .and_then(|v| v.get("features")?.get("hooks")?.as_bool())
        == Some(false)
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    fn doc(agent: &str) -> Value {
        let mut d = json!({});
        crate::agents::install_into(&mut d, agent, &format!("/usr/local/bin/ctx endpoint hook {agent}"), 30).unwrap();
        d
    }

    #[test]
    fn installed_hooks_are_partial_never_protected() {
        for agent in [CODEX, CURSOR] {
            let i = assess(agent, &[("user", Some(doc(agent)))], false, Mode::Enforce);
            assert_eq!(i.status, Status::PartiallyProtected, "{agent}");
            assert!(i.events.iter().all(|e| e.scope.as_deref() == Some("user")));
            assert_eq!(
                assess(agent, &[("user", None)], false, Mode::Enforce).status,
                Status::NotInstalled
            );
            assert_eq!(
                assess(agent, &[("user", Some(doc(agent)))], false, Mode::Shadow).status,
                Status::ObservationOnly
            );
        }
        let i = assess(CODEX, &[("user", Some(doc(CODEX)))], true, Mode::Enforce);
        assert_eq!(i.status, Status::Degraded);
    }

    #[test]
    fn another_tools_hooks_do_not_count() {
        let theirs =
            json!({"hooks": {"PreToolUse": [{"matcher": "*", "hooks": [{"type": "command", "command": "lint.sh"}]}]}});
        assert_eq!(
            assess(CODEX, &[("user", Some(theirs))], false, Mode::Enforce).status,
            Status::NotInstalled
        );
        assert!(codex_hooks_disabled("[features]\nhooks = false\n"));
        assert!(!codex_hooks_disabled("[features]\nhooks = true\n"));
        assert!(!codex_hooks_disabled("model = \"x\"\n"));
    }
}
