//! `ctx endpoint serve`, `ctx endpoint service` and the hook as a client of the
//! endpoint service.
//!
//! The hook sends its event, and the agent's environment the analysis reads, to the
//! service over its socket. Without an answer it decides in this process when the
//! deployment allows that (`individual`, `[service] required` unset) and refuses
//! the tool call otherwise.

use std::io::Read;
use std::path::PathBuf;
use std::process::ExitCode;
use std::time::Duration;

use contextos_endpoint::engine::now;
use contextos_endpoint::service::client::{self, CallError, socket_path};
use contextos_endpoint::service::net::{Options, run};
use contextos_endpoint::service::wire::{Request, Verb};
use serde_json::{Value, json};

use crate::Failure;
use crate::endpoint::{endpoint, executor_command_via, state_dir};
use crate::endpoint_args::ServiceAction;

/// How long the hook waits for the service: `--wait` (which `install` sets below the
/// agent's hook timeout), else `$CONTEXTOS_ENDPOINT_IPC_TIMEOUT_MS`, else 15 s.
fn hook_timeout(wait: Option<u64>) -> Duration {
    wait.map_or_else(ipc_timeout, Duration::from_secs)
}

pub(crate) fn ipc_timeout() -> Duration {
    let ms = std::env::var("CONTEXTOS_ENDPOINT_IPC_TIMEOUT_MS")
        .ok()
        .and_then(|v| v.parse().ok())
        .unwrap_or(15_000);
    Duration::from_millis(ms)
}

/// Answers one hook event of `agent` read from standard input.
pub(crate) fn hook(agent: &str, wait: Option<u64>) -> ExitCode {
    let started = std::time::Instant::now();
    let mut input = String::new();
    let event: Value = match std::io::stdin().take(16 * 1024 * 1024).read_to_string(&mut input) {
        Ok(_) => serde_json::from_str(&input).unwrap_or(Value::Null),
        Err(_) => Value::Null,
    };
    let answer = if event.is_object() {
        let socket = socket_path(&state_dir());
        let env: std::collections::HashMap<String, String> = std::env::vars().collect();
        match client::hook_as(agent, &socket, event.clone(), env, now(), hook_timeout(wait)) {
            Ok(answer) => answer,
            Err(error) => without(agent, &event, &error),
        }
    } else {
        unreadable(agent)
    };
    if !answer.stdout.is_empty() {
        println!("{}", answer.stdout);
    }
    let wall_ms = u64::try_from(started.elapsed().as_millis()).unwrap_or(u64::MAX);
    contextos_endpoint::resources::record_hook(&state_dir(), now(), wall_ms);
    ExitCode::from(u8::try_from(answer.exit_code).unwrap_or(1))
}

/// The answer when the service gave none.
fn without(agent: &str, event: &Value, error: &CallError) -> contextos_endpoint::hook::HookAnswer {
    let endpoint = endpoint();
    if let Some(refusal) = client::without_service_as(agent, &endpoint, event, error) {
        return refusal;
    }
    if *error != CallError::Absent {
        eprintln!("ContextOS: {error}; deciding in the hook instead");
    }
    contextos_endpoint::hook::answer_for(agent, &endpoint, event, now(), "hook")
}

/// An event that cannot be read cannot be decided: refuse it in enforce mode.
fn unreadable(agent: &str) -> contextos_endpoint::hook::HookAnswer {
    let enforce = endpoint().policy.mode == contextos_endpoint::policy::Mode::Enforce;
    if agent != contextos_endpoint::hook::AGENT {
        // Codex and Cursor read a denial from their own answer (Cursor also from
        // exit status 2); an event that cannot be read cannot be named, so refuse.
        return if enforce {
            contextos_endpoint::hook::refusal(agent, "the hook event could not be read")
        } else {
            contextos_endpoint::hook::HookAnswer::default()
        };
    }
    contextos_endpoint::hook::HookAnswer {
        stdout: if enforce {
            json!({"hookSpecificOutput": {"hookEventName": "PreToolUse", "permissionDecision": "deny",
                "permissionDecisionReason": "ContextOS: the hook event could not be read"}})
            .to_string()
        } else {
            String::new()
        },
        exit_code: 0,
    }
}

/// Whether this process may decide (or execute) without the service: an
/// `individual` endpoint that does not require it, with a policy it can read.
fn may_act_alone(endpoint: &contextos_endpoint::engine::Endpoint) -> bool {
    let policy = &endpoint.policy;
    contextos_endpoint::system::current().unpinned()
        && !policy.service.required_under(policy.profile)
        && !matches!(
            endpoint.source,
            contextos_endpoint::engine::PolicySource::Invalid { .. }
        )
}

/// Runs ticket `id`: the service claims it and records the outcome, and the command
/// runs here. Without the service, in this process when the deployment allows it.
pub(crate) fn execute(id: &str) -> contextos_endpoint::dispatch::Executed {
    let dir = state_dir();
    let endpoint = endpoint();
    let env: std::collections::HashMap<String, String> = std::env::vars().collect();
    let home = std::env::var_os("HOME").map(PathBuf::from);
    match contextos_endpoint::service::remote_exec::execute(
        &socket_path(&dir),
        id,
        env,
        home.as_deref(),
        endpoint.detectors(),
        ipc_timeout(),
        now,
    ) {
        Ok(executed) => executed,
        // The service's refusal of this caller is a decision, not an outage.
        Err(CallError::Refused(r)) => {
            contextos_endpoint::dispatch::Executed::refused(format!("the endpoint service refused: {}", r.message))
        }
        Err(_) if may_act_alone(&endpoint) => endpoint.execute(id, now()),
        Err(e) => contextos_endpoint::dispatch::Executed::refused(format!(
            "{e}; commands are not run without the endpoint service"
        )),
    }
}

/// The service's own user, for the executor to trust its socket, when the deployment
/// runs agents as another user (a managed policy names them).
fn service_uid() -> Option<u32> {
    let uid = client::euid();
    let (policy, _) = contextos_endpoint::engine::load_policy(&state_dir());
    let agents = policy
        .service
        .holders(contextos_endpoint::service::wire::Role::Agent, uid, policy.profile);
    (agents != [uid]).then_some(uid)
}

/// Runs the service in the foreground.
pub(crate) fn serve(socket: Option<PathBuf>) -> ExitCode {
    let dir = state_dir();
    let socket = socket.unwrap_or_else(|| socket_path(&dir));
    eprintln!("contextos-endpointd: serving {} on {}", dir.display(), socket.display());
    let options = Options {
        executor_command: executor_command_via(&dir, Some(&socket), service_uid()),
        dir,
        socket,
    };
    match run(options) {
        Ok(()) => ExitCode::SUCCESS,
        Err(e) => {
            eprintln!("contextos-endpointd: {e}");
            ExitCode::from(1)
        }
    }
}

/// `ctx endpoint service <action>`.
pub(crate) fn service(action: ServiceAction) -> Result<Value, Failure> {
    let verb = match action {
        ServiceAction::Health => Verb::Health,
        ServiceAction::Sweep => Verb::Sweep,
        ServiceAction::Reload => Verb::Reload,
        ServiceAction::Stop => Verb::Shutdown,
    };
    let socket = socket_path(&state_dir());
    client::call(&socket, &Request::new(verb, Value::Null, now()), ipc_timeout())
        .map_err(|e| Failure::Rejected(json!({"socket": socket, "error": e.to_string()})))
}

/// The service as `ctx endpoint status` reports it.
pub(crate) fn status(policy: &contextos_endpoint::policy::Policy) -> Value {
    let socket = socket_path(&state_dir());
    let required = policy.service.required_under(policy.profile);
    match client::call(
        &socket,
        &Request::new(Verb::Health, Value::Null, now()),
        Duration::from_secs(2),
    ) {
        Ok(health) => json!({"running": true, "socket": socket, "required": required, "health": health}),
        Err(e) => json!({"running": false, "socket": socket, "required": required, "reason": e.to_string(),
            "without_it": if required { "tool calls are refused" } else { "hooks decide in their own process" }}),
    }
}
