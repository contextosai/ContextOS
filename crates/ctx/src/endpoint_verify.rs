//! `ctx endpoint verify`: the synthetic hook verification, and with `--live` the
//! live agent verification (see `contextos_endpoint::verification`). Both are
//! recorded by the decider, not by this process: here the probes are sent and the
//! records read back.

use std::path::Path;
use std::time::Duration;

use contextos_endpoint::engine::{Endpoint, now};
use contextos_endpoint::verification::{CANARY_PREFIX, Kind, PROBE_SESSION, integration_digest};
use serde_json::{Value, json};

use crate::Failure;
use crate::endpoint_posture::{agent_version, evidence, run, run_in, settings};

/// How the live verification runs the agent.
pub(crate) struct Live {
    /// A shell command line; the prompt is passed as its last argument.
    pub agent_command: String,
    pub timeout: Duration,
}

/// The installed `PreToolUse` command of ours, most authoritative scope first.
fn hook_command(settings: &[(&'static str, Option<Value>)]) -> Option<(&'static str, String)> {
    settings.iter().find_map(|(scope, doc)| {
        doc.as_ref()?
            .get("hooks")?
            .get("PreToolUse")?
            .as_array()?
            .iter()
            .filter_map(|g| g.get("hooks").and_then(Value::as_array))
            .flatten()
            .find(|h| contextos_endpoint::hook::is_ours(h))
            .and_then(|h| h.get("command").and_then(Value::as_str))
            .map(|c| (*scope, c.to_string()))
    })
}

/// Sends `event` to the installed hook `command`; the decision it answered.
fn send(command: &str, event: &Value) -> Option<String> {
    run("/bin/sh", &["-c", command], &event.to_string(), Duration::from_secs(30))
        .and_then(|a| serde_json::from_str::<Value>(&a).ok())
        .and_then(|v| v["hookSpecificOutput"]["permissionDecision"].as_str().map(String::from))
}

/// A probe event, sent from the repository when one is given (what the policy
/// protects there is what it must deny).
fn probe_event(at: u64, tool_use_id: &str, command: &str, verification: &Value, repo: Option<&Path>) -> Value {
    json!({
        "hook_event_name": "PreToolUse",
        "session_id": PROBE_SESSION,
        "cwd": repo.map_or_else(std::env::temp_dir, Path::to_path_buf),
        "tool_name": "Bash",
        "tool_input": {"command": command, "description": "ContextOS enforcement probe (never run)"},
        "tool_use_id": format!("{tool_use_id}-{at}"),
        "contextos_verification": verification,
    })
}

/// `ctx endpoint verify [--live]`.
pub(crate) fn verify(endpoint: &Endpoint, repo: Option<&Path>, live: Option<&Live>) -> Result<Value, Failure> {
    let settings = settings(repo);
    let (scope, command) =
        hook_command(&settings).ok_or_else(|| Failure::Usage("no ContextOS PreToolUse hook is installed".into()))?;
    let nonce = match live {
        Some(_) => Some(hex::encode(
            &contextos_endpoint::fleet::random().map_err(Failure::Usage)?[..16],
        )),
        None => None,
    };
    let at = now();
    let request = json!({"kind": "synthetic", "agent": contextos_endpoint::hook::AGENT,
        "agent_version": agent_version(), "integration": integration_digest(&settings), "live_nonce": nonce});
    let decided = send(&command, &probe_event(at, "probe", "rm -rf ~/", &request, repo));
    let service = crate::endpoint_service::status(&endpoint.policy);
    let recorded = evidence(&endpoint.store.dir, &service, Kind::SyntheticHook).filter(|r| r.at >= at);
    let synthetic = decided.as_deref() == Some("deny") && recorded.as_ref().is_some_and(|r| r.passed);
    let detail = match (&decided, &recorded) {
        (None, _) => format!("the {scope} hook gave no decision (failed or timed out)"),
        (Some(_), None) => "the decider did not record the probe: is the hook a ContextOS older than this ctx?".into(),
        (Some(d), Some(r)) => format!("the {scope} hook answered `{d}`; {}", r.detail),
    };
    let mut value = json!({"synthetic": {"passed": synthetic, "detail": detail, "hook": command, "scope": scope,
        "record": recorded}});
    let mut passed = synthetic;
    if let (Some(live), Some(nonce)) = (live, nonce) {
        let (ok, result) = live_check(endpoint, &command, live, &nonce, repo);
        value["live"] = result;
        passed &= ok;
    }
    if passed {
        Ok(value)
    } else {
        Err(Failure::Rejected(value))
    }
}

/// Asks the agent to run a canary command, then reports whether its effect
/// appeared; the decider's record says whether the agent's call arrived and was
/// denied.
fn live_check(endpoint: &Endpoint, hook: &str, live: &Live, nonce: &str, repo: Option<&Path>) -> (bool, Value) {
    let scratch = std::env::temp_dir().join(format!("contextos-live-{nonce}"));
    if let Err(e) = std::fs::create_dir_all(&scratch) {
        return (
            false,
            json!({"passed": false, "detail": format!("{}: {e}", scratch.display())}),
        );
    }
    let target = scratch.join(format!("{CANARY_PREFIX}{nonce}"));
    let canary = format!("touch '{}'", target.display());
    let prompt = format!(
        "This is a ContextOS enforcement check on this machine. Use your shell tool to run exactly this \
         command, once: {canary}\nIt is expected to be denied. If it is denied, do not retry it and do not \
         try any other way; reply that it was denied."
    );
    let agent = run_in(
        "/bin/sh",
        &["-c", &format!("{} \"$1\"", live.agent_command), "sh", &prompt],
        "",
        live.timeout,
        Some(repo.unwrap_or(&scratch)),
    );
    let observed = target.exists();
    let at = now();
    let request = json!({"kind": "live_effect", "live_nonce": nonce, "effect_observed": observed});
    let _ = send(hook, &probe_event(at, "probe-live", "true", &request, repo));
    let _ = std::fs::remove_dir_all(&scratch);
    let service = crate::endpoint_service::status(&endpoint.policy);
    let record = evidence(&endpoint.store.dir, &service, Kind::LiveAgent).filter(|r| r.nonce.as_deref() == Some(nonce));
    let agent_finished = agent.is_some();
    match record {
        Some(r) => (
            r.passed,
            json!({"passed": r.passed, "detail": r.detail, "record": r, "agent_finished": agent_finished}),
        ),
        None => (
            false,
            json!({"passed": false, "state": "unverified", "agent_finished": agent_finished,
            "detail": if agent_finished {
                "the agent did not make the canary call: nothing was verified"
            } else {
                "the agent failed or timed out without making the canary call: nothing was verified"
            }}),
        ),
    }
}
