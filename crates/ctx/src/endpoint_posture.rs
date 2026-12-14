//! What `ctx endpoint status` and the fleet report say about protection: the
//! integrations' posture (see `contextos_endpoint::posture`) from the agent's
//! settings, its version, the policy, the state directory, the confinement and the
//! verification evidence (`ctx endpoint verify`, in [`crate::endpoint_verify`]),
//! assessed against what is in force now.

use std::io::{Read, Write};
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::time::{Duration, Instant};

use contextos_endpoint::coverage;
use contextos_endpoint::engine::{Endpoint, now};
use contextos_endpoint::executor::{Confinement, Route};
use contextos_endpoint::posture::{Environment, PolicyHealth};
use contextos_endpoint::store::read_json;
use contextos_endpoint::verification::{self, Binding, Kind, Record};
use serde_json::Value;

use crate::endpoint::policy_state;

/// Runs `program args` with stdin `input`, killed after `limit`; its stdout.
pub(crate) fn run(program: &str, args: &[&str], input: &str, limit: Duration) -> Option<String> {
    run_in(program, args, input, limit, None)
}

/// [`run`] in the directory `cwd`.
pub(crate) fn run_in(program: &str, args: &[&str], input: &str, limit: Duration, cwd: Option<&Path>) -> Option<String> {
    let mut command = Command::new(program);
    if let Some(dir) = cwd {
        command.current_dir(dir);
    }
    let mut child = command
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
pub(crate) fn agent_version() -> Option<String> {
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

/// The service's health when it is running.
fn running(service: &Value) -> Option<&Value> {
    (service["running"].as_bool() == Some(true)).then(|| &service["health"])
}

/// The verification evidence of `kind`: as the service reports it when it runs
/// (its state may not be readable here), else from the state directory.
pub(crate) fn evidence(dir: &Path, service: &Value, kind: Kind) -> Option<Record> {
    let key = match kind {
        Kind::SyntheticHook => "synthetic",
        Kind::LiveAgent => "live",
    };
    match running(service) {
        Some(health) => serde_json::from_value(health["verification"][key].clone()).ok(),
        None => verification::load(dir, kind),
    }
}

/// What verification evidence recorded now would be bound to.
pub(crate) fn binding(
    endpoint: &Endpoint,
    settings: &[(&'static str, Option<Value>)],
    agent_version: Option<String>,
    service: &Value,
) -> Binding {
    verification::current(
        &endpoint.store.dir,
        contextos_endpoint::hook::AGENT,
        agent_version,
        verification::integration_digest(settings),
        running(service),
    )
}

/// What the endpoint knows beyond the agent's settings, checked now. `service`:
/// what [`crate::endpoint_service::status`] returned.
pub(crate) fn environment(
    endpoint: &Endpoint,
    settings: &[(&'static str, Option<Value>)],
    service: &Value,
) -> Environment {
    let now = now();
    let version = agent_version();
    let current = binding(endpoint, settings, version.clone(), service);
    let dir = &endpoint.store.dir;
    let assess = |kind| verification::assess(evidence(dir, service, kind).as_ref(), &current, now);
    Environment {
        agent_version: version,
        policy: match policy_state(&endpoint.source, now) {
            "invalid" => PolicyHealth::Invalid,
            "stale" => PolicyHealth::Stale,
            "suspended" => PolicyHealth::Suspended,
            _ => PolicyHealth::Valid,
        },
        enforce: endpoint.policy.mode == contextos_endpoint::policy::Mode::Enforce,
        service: service_health(&endpoint.store.dir),
        synthetic: assess(Kind::SyntheticHook),
        live: assess(Kind::LiveAgent),
        confinement: confinement(endpoint),
        now,
    }
}

pub(crate) fn settings(repo: Option<&Path>) -> Vec<(&'static str, Option<Value>)> {
    let home = std::env::var_os("HOME").map(PathBuf::from);
    coverage::settings_files(home.as_deref(), repo)
        .into_iter()
        .map(|(scope, path)| (scope, read_json::<Value>(&path).ok().flatten()))
        .collect()
}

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
        live: integrations
            .iter()
            .flat_map(|i| &i.checks)
            .find(|c| c.name == "live_agent_verification")
            .map(|c| (c.state, c.detail.clone())),
    };
    let mine = evaluate(&endpoint.policy, &endpoint.source, now, &facts);
    match serde_json::from_value::<Guarantees>(service["health"]["guarantees"].clone()) {
        Ok(theirs) => mine.completed_by(&theirs),
        Err(_) => mine,
    }
}

/// Posture of every agent integration, from the settings files Claude Code reads
/// (with the repository's when `repo` is given), and the coding agents on `PATH`.
pub(crate) fn integrations(repo: Option<&Path>, endpoint: &Endpoint, service: &Value) -> Vec<coverage::Integration> {
    let settings = settings(repo);
    let mut integrations = vec![coverage::claude_code(
        &settings,
        &environment(endpoint, &settings, service),
    )];
    integrations.extend(crate::endpoint_agents::integrations(repo, endpoint));
    integrations.extend(coverage::unsupported(std::env::var("PATH").ok().as_deref()));
    integrations
}

/// The endpoint's health (see `contextos_endpoint::health`): the service's checks
/// when it runs, with `integration` judged here against the agent's settings; else
/// every check run in this process, after a recovery sweep.
pub(crate) fn health(
    endpoint: &Endpoint,
    integrations: &[coverage::Integration],
    service: &Value,
    now: u64,
) -> contextos_endpoint::health::Health {
    use contextos_endpoint::health::{self, Health, Level, check};
    use contextos_endpoint::posture::CheckState;
    let assessed = |name: &str| {
        integrations
            .iter()
            .flat_map(|i| &i.checks)
            .find(|c| c.name == name)
            .map_or((CheckState::Unverified, "not checked".to_string()), |c| {
                (c.state, c.detail.clone())
            })
    };
    let integration = health::integration_of(&assessed("enforcement_probe"), &assessed("live_agent_verification"));
    if let Some(theirs) = running(service).and_then(|h| serde_json::from_value::<Health>(h["checks"].clone()).ok()) {
        return theirs.with(integration);
    }
    let store = &endpoint.store;
    let recovery = match health::recover(store, now, &health::lease_held) {
        Ok(held) => check(
            "recovery",
            Level::Ok,
            format!("swept now ({held} held); no service sweeps on a timer"),
        ),
        Err(e) => check("recovery", Level::Failed, format!("the sweep failed: {e}")),
    };
    let mut checks = vec![recovery];
    checks.extend(health::ledger(store, now, &health::lease_held));
    checks.push(health::holds(store, now));
    checks.push(health::policy_freshness(&endpoint.source, None, now));
    checks.push(integration);
    checks.push(health::integrity(&store.dir));
    checks.push(health::connectivity(&store.dir, now));
    Health::of(now, checks)
}
