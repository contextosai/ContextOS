//! `ctx endpoint install|uninstall codex|cursor` and their coverage (see
//! `contextos_endpoint::agents`). Claude Code's settings stay in `endpoint.rs`.

use std::path::{Path, PathBuf};

use contextos_endpoint::agent_coverage;
use contextos_endpoint::agents::{self, CODEX, CURSOR};
use contextos_endpoint::coverage::Integration;
use contextos_endpoint::engine::Endpoint;
use contextos_endpoint::store::{read_json, write_json};
use serde_json::{Value, json};

use crate::Failure;
use crate::endpoint_args::Scope;

fn home() -> Option<PathBuf> {
    std::env::var_os("HOME").map(PathBuf::from)
}

/// The hook file `agent` reads at `scope`.
fn hook_file(agent: &str, scope: Scope, cwd: &Path) -> Result<PathBuf, Failure> {
    let repo = contextos_endpoint::paths::repository_root(cwd).unwrap_or_else(|| cwd.to_path_buf());
    let files = agent_coverage::hook_files(agent, home().as_deref(), Some(&repo));
    let wanted = match scope {
        Scope::User => "user",
        Scope::Project => "project",
        Scope::Managed => "managed",
    };
    files
        .into_iter()
        .find(|(s, _)| *s == wanted)
        .map(|(_, p)| p)
        .ok_or_else(|| Failure::Usage(format!("{agent} has no {wanted} hook file here (is HOME set?)")))
}

fn hook_command(agent: &str, wait: u64) -> String {
    let exe = std::env::current_exe().map_or_else(|_| "ctx".into(), |p| p.to_string_lossy().into_owned());
    format!(
        "{} endpoint hook {agent} --wait {wait}",
        contextos_endpoint::observe::shell_quote(&exe)
    )
}

pub(crate) fn install(agent: &str, scope: Scope, cwd: &Path, timeout: u64) -> Result<Value, Failure> {
    let wait = contextos_endpoint::system_files::hook_wait(timeout);
    if scope == Scope::Managed {
        let system = contextos_endpoint::system::current().system().ok_or_else(|| {
            Failure::Usage(
                "managed hooks are pinned to a managed endpoint: install it first with `ctx endpoint system install`"
                    .into(),
            )
        })?;
        let command = format!(
            "{} endpoint hook {agent} --wait {wait}",
            contextos_endpoint::observe::shell_quote(&system.executable.to_string_lossy())
        );
        let mut doc = json!({});
        agents::install_into(&mut doc, agent, &command, timeout).map_err(Failure::Usage)?;
        let (install_as, note) = if agent == CODEX {
            (
                json!("/etc/codex/hooks.json"),
                "install as root (or through MDM); add `allow_managed_hooks_only = true` and `[features] hooks = true` to Codex's requirements.toml so user and project hooks cannot replace or switch these off",
            )
        } else {
            (
                json!("~/.cursor/hooks.json for each user, written by MDM"),
                "Cursor reads hooks from the user's and the project's hooks.json; a user can edit their own file, so distribute it with device management and check it with `ctx endpoint status`",
            )
        };
        return Ok(json!({"install_as": install_as, "hooks": doc, "note": note}));
    }
    let path = hook_file(agent, scope, cwd)?;
    let mut doc: Value = read_json(&path).map_err(Failure::Usage)?.unwrap_or_else(|| json!({}));
    agents::install_into(&mut doc, agent, &hook_command(agent, wait), timeout).map_err(Failure::Usage)?;
    if let Some(dir) = path.parent() {
        std::fs::create_dir_all(dir).map_err(|e| Failure::Usage(format!("{}: {e}", dir.display())))?;
    }
    write_json(&path, &doc).map_err(Failure::Usage)?;
    let events = if agent == CODEX {
        agents::CODEX_EVENTS
    } else {
        agents::CURSOR_EVENTS
    };
    let mut note = "user and project hooks can be removed by the user; use --scope managed for enforcement".to_owned();
    if agent == CODEX {
        note.push_str("; Codex runs a new user or project hook only after it is trusted in `/hooks`");
    }
    Ok(json!({"installed": path, "events": events, "note": note}))
}

pub(crate) fn uninstall(agent: &str, scope: Scope, cwd: &Path) -> Result<Value, Failure> {
    if scope == Scope::Managed {
        return Err(Failure::Usage("managed hooks are changed by an administrator".into()));
    }
    let path = hook_file(agent, scope, cwd)?;
    let mut doc: Value = read_json(&path).map_err(Failure::Usage)?.unwrap_or_else(|| json!({}));
    if let Some(hooks) = doc.get_mut("hooks").and_then(Value::as_object_mut) {
        agents::remove_ours(hooks, agent);
    }
    write_json(&path, &doc).map_err(Failure::Usage)?;
    Ok(json!({"uninstalled": path}))
}

fn on_path(name: &str) -> bool {
    std::env::var_os("PATH").is_some_and(|p| std::env::split_paths(&p).any(|d| d.join(name).is_file()))
}

/// Codex and Cursor integrations, listed when the agent is on `PATH` or a hook file
/// of theirs exists.
pub(crate) fn integrations(repo: Option<&Path>, endpoint: &Endpoint) -> Vec<Integration> {
    let home = home();
    let mut out = Vec::new();
    for (agent, executables) in [(CODEX, &["codex"][..]), (CURSOR, &["cursor-agent", "cursor"][..])] {
        let paths = agent_coverage::hook_files(agent, home.as_deref(), repo);
        let files: Vec<(&'static str, Option<Value>)> = paths
            .iter()
            .map(|(s, p)| (*s, read_json::<Value>(p).ok().flatten()))
            .collect();
        // The desktop app is rarely on PATH, but it keeps its folder in the home
        // directory: that it exists still says the agent is used here once its
        // hooks file is gone.
        let config_dir = match agent {
            CODEX => std::env::var_os("CODEX_HOME")
                .map(std::path::PathBuf::from)
                .or_else(|| home.as_ref().map(|h| h.join(".codex"))),
            _ => home.as_ref().map(|h| h.join(".cursor")),
        };
        let present = executables.iter().any(|e| on_path(e))
            || files.iter().any(|(_, d)| d.is_some())
            || config_dir.is_some_and(|d| d.is_dir());
        if !present {
            continue;
        }
        let disabled = agent == CODEX
            && home.as_ref().is_some_and(|h| {
                std::fs::read_to_string(h.join(".codex/config.toml"))
                    .is_ok_and(|c| agent_coverage::codex_hooks_disabled(&c))
            });
        out.push(agent_coverage::assess(agent, &files, disabled, endpoint.policy.mode));
    }
    out
}
