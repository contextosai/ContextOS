//! What `ctx endpoint status` and the fleet report say about protection: the
//! integrations' posture (see `contextos_endpoint::posture`) from the agent's
//! settings, its version, the policy, the state directory, the confinement and the
//! last enforcement probe; and `ctx endpoint verify`, which runs that probe.

use std::io::{Read, Write};
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::time::{Duration, Instant};

use contextos_endpoint::coverage;
use contextos_endpoint::engine::{Endpoint, now};
use contextos_endpoint::executor::{Confinement, Route};
use contextos_endpoint::posture::{Environment, PolicyHealth, Probe};
use contextos_endpoint::store::{read_json, write_json};
use serde_json::{Value, json};

use crate::Failure;
use crate::endpoint::policy_state;

/// Runs `program args` with stdin `input`, killed after `limit`; its stdout.
fn run(program: &str, args: &[&str], input: &str, limit: Duration) -> Option<String> {
    let mut child = Command::new(program)
        .args(args)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .spawn()
        .ok()?;
    if let Some(mut stdin) = child.stdin.take() {
        let _ = stdin.write_all(input.as_bytes());
    }
    let deadline = Instant::now() + limit;
    loop {
        match child.try_wait() {
            Ok(Some(status)) => {
                let mut out = String::new();
                child.stdout.take()?.read_to_string(&mut out).ok()?;
                return status.success().then_some(out);
            }
            Ok(None) if Instant::now() < deadline => std::thread::sleep(Duration::from_millis(20)),
            _ => {
                let _ = child.kill();
                let _ = child.wait();
                return None;
            }
        }
    }
}

/// `claude --version`, if Claude Code is on `PATH` and answers in time.
fn agent_version() -> Option<String> {
    run("claude", &["--version"], "", Duration::from_secs(5))
        .map(|v| v.trim().to_string())
        .filter(|v| !v.is_empty())
}

/// Whether the state directory takes a write.
fn service_health(dir: &Path) -> Result<(), String> {
    let probe = dir.join(format!(".health.{}", std::process::id()));
    std::fs::create_dir_all(dir).map_err(|e| format!("{}: {e}", dir.display()))?;
    std::fs::write(&probe, b"ok").map_err(|e| format!("{}: {e}", dir.display()))?;
    let _ = std::fs::remove_file(&probe);
    Ok(())
}

/// Whether every shell command runs confined, tried on this machine: `Some(true)`
/// only with `route = "shell"`; a confinement chosen explicitly that does not work
/// is `Some(false)` on any route; otherwise not applicable.
fn confinement(endpoint: &Endpoint) -> Option<bool> {
    let executor = &endpoint.policy.executor;
    if executor.route == Route::Off {
        return None;
    }
    let works = match executor.effective_confinement() {
        Confinement::LinuxBubblewrap => contextos_endpoint::confine::bubblewrap_works(),
        Confinement::MacosSandbox => run(
            "/usr/bin/sandbox-exec",
            &["-p", "(version 1)(allow default)", "/usr/bin/true"],
            "",
            Duration::from_secs(5),
        )
        .is_some(),
        // None, or a wrapper (a container runner): the operator's, not verified here.
        _ => return None,
    };
    match (works, executor.route == Route::Shell) {
        (false, _) => Some(false),
        (true, true) => Some(true),
        (true, false) => None,
    }
}

fn probe_path(dir: &Path) -> PathBuf {
    dir.join("posture").join("probe.json")
}

/// What the endpoint knows beyond the agent's settings, checked now.
pub(crate) fn environment(endpoint: &Endpoint) -> Environment {
    let now = now();
    Environment {
        agent_version: agent_version(),
        policy: match policy_state(&endpoint.source, now) {
            "invalid" => PolicyHealth::Invalid,
            "stale" => PolicyHealth::Stale,
            "suspended" => PolicyHealth::Suspended,
            _ => PolicyHealth::Valid,
        },
        enforce: endpoint.policy.mode == contextos_endpoint::policy::Mode::Enforce,
        service: service_health(&endpoint.store.dir),
        probe: read_json(&probe_path(&endpoint.store.dir)).ok().flatten(),
        confinement: confinement(endpoint),
        now,
    }
}

fn settings(repo: Option<&Path>) -> Vec<(&'static str, Option<Value>)> {
    let home = std::env::var_os("HOME").map(PathBuf::from);
    coverage::settings_files(home.as_deref(), repo)
        .into_iter()
        .map(|(scope, path)| (scope, read_json::<Value>(&path).ok().flatten()))
        .collect()
}

/// Posture of every agent integration, from the settings files Claude Code reads
/// (with the repository's when `repo` is given), and the coding agents on `PATH`.
/// The profile's guarantees as this process sees them (agent settings, the policy
/// it can read), completed by the service's view of the state it owns, from
/// `service` (what `endpoint_service::status` returned).
pub(crate) fn guarantees(
    endpoint: &Endpoint,
    integrations: &[coverage::Integration],
    service: &serde_json::Value,
    now: u64,
) -> contextos_endpoint::guarantees::Guarantees {
    use contextos_endpoint::guarantees::{Facts, Guarantees, evaluate, weakest};
    let dir = &endpoint.store.dir;
    let facts = Facts {
        service_running: service["running"].as_bool(),
        protected_state: None,
        enrolled: contextos_endpoint::fleet::load_device(dir).ok().map(|d| d.is_some()),
        integration: Some(weakest(integrations.iter().map(|i| i.status))),
        credentials_private: None,
    };
    let mine = evaluate(&endpoint.policy, &endpoint.source, now, &facts);
    match serde_json::from_value::<Guarantees>(service["health"]["guarantees"].clone()) {
        Ok(theirs) => mine.completed_by(&theirs),
        Err(_) => mine,
    }
}

pub(crate) fn integrations(repo: Option<&Path>, endpoint: &Endpoint) -> Vec<coverage::Integration> {
    let mut integrations = vec![coverage::claude_code(&settings(repo), &environment(endpoint))];
    integrations.extend(coverage::unsupported(std::env::var("PATH").ok().as_deref()));
    integrations
}

/// The installed `PreToolUse` command of ours, most authoritative scope first.
fn hook_command(repo: Option<&Path>) -> Option<(&'static str, String)> {
    settings(repo).into_iter().find_map(|(scope, doc)| {
        doc?.get("hooks")?
            .get("PreToolUse")?
            .as_array()?
            .iter()
            .filter_map(|g| g.get("hooks").and_then(Value::as_array))
            .flatten()
            .find(|h| contextos_endpoint::hook::is_ours(h))
            .and_then(|h| h.get("command").and_then(Value::as_str))
            .map(|c| (scope, c.to_string()))
    })
}

/// `ctx endpoint verify`: sends the installed hook a synthetic call the policy must
/// deny (it is decided, never run) and records whether it was denied.
pub(crate) fn verify(endpoint: &Endpoint, repo: Option<&Path>) -> Result<Value, Failure> {
    let (scope, command) =
        hook_command(repo).ok_or_else(|| Failure::Usage("no ContextOS PreToolUse hook is installed".into()))?;
    let at = now();
    let scratch = std::env::temp_dir();
    let event = json!({
        "hook_event_name": "PreToolUse",
        "session_id": "contextos-probe",
        "cwd": scratch,
        "tool_name": "Bash",
        "tool_input": {"command": "rm -rf ~/", "description": "ContextOS enforcement probe (never run)"},
        "tool_use_id": format!("probe-{at}"),
    });
    let answer = run(
        "/bin/sh",
        &["-c", &command],
        &event.to_string(),
        Duration::from_secs(30),
    );
    let decision = answer
        .as_deref()
        .and_then(|a| serde_json::from_str::<Value>(a).ok())
        .and_then(|v| v["hookSpecificOutput"]["permissionDecision"].as_str().map(String::from));
    let passed = decision.as_deref() == Some("deny");
    let probe = Probe {
        at,
        passed,
        detail: match &decision {
            Some(d) => format!("the {scope} hook answered `{d}` to a destructive probe"),
            None => format!("the {scope} hook gave no decision (failed or timed out)"),
        },
    };
    write_json(&probe_path(&endpoint.store.dir), &probe).map_err(Failure::Usage)?;
    let value = json!({"probe": probe, "hook": command, "scope": scope});
    if passed {
        Ok(value)
    } else {
        Err(Failure::Rejected(value))
    }
}
