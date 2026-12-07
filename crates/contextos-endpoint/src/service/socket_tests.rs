//! The service on a real Unix socket: peer credentials, limits, binding,
//! restart, concurrency and the client's checks of the socket it talks to.

use std::io::{Read, Write};
use std::os::unix::fs::PermissionsExt;
use std::os::unix::net::UnixStream;
use std::path::PathBuf;
use std::time::Duration;

use serde_json::{Value, json};

use super::hook_body;
use crate::engine::now;
use crate::engine::tests::{Harness, POLICY};
use crate::service::client::{CallError, call};
use crate::service::net::{Options, Running, start};
use crate::service::wire::{Request, Response, Verb};

const WAIT: Duration = Duration::from_secs(10);

/// A short private directory for a socket (socket paths are limited to ~100 bytes).
pub(crate) fn socket_dir(name: &str) -> PathBuf {
    let dir = std::env::temp_dir().join(format!("cxs-{}-{name}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(0o700)).unwrap();
    dir
}

pub(crate) fn running(h: &Harness, name: &str) -> Running {
    start(Options {
        dir: h.state.clone(),
        socket: socket_dir(name).join("s.sock"),
        executor_command: "ctx endpoint exec".into(),
    })
    .unwrap()
}

fn request(r: &Running, verb: Verb, body: Value) -> Result<Value, CallError> {
    call(&r.socket, &Request::new(verb, body, now()), WAIT)
}

/// Sends raw bytes and reads the response frame.
fn raw(r: &Running, bytes: &[u8]) -> Response {
    let mut stream = UnixStream::connect(&r.socket).unwrap();
    stream.set_read_timeout(Some(WAIT)).unwrap();
    stream.write_all(bytes).unwrap();
    let mut header = [0u8; 4];
    stream.read_exact(&mut header).unwrap();
    let mut body = vec![0u8; u32::from_be_bytes(header) as usize];
    stream.read_exact(&mut body).unwrap();
    serde_json::from_slice(&body).unwrap()
}

#[test]
fn the_caller_is_named_by_the_kernel() {
    let h = Harness::new("sock-peer", POLICY);
    let r = running(&h, "peer");
    let health = request(&r, Verb::Health, Value::Null).unwrap();
    let me = rustix::process::geteuid().as_raw();
    assert_eq!(health["caller"]["uid"], me);
    assert_eq!(health["uid"], me, "the socket's owner is the service's user");
    assert_eq!(
        health["caller"]["roles"],
        json!(["agent", "approver", "reconciler", "admin"])
    );
    r.stop();
}

#[test]
fn oversized_malformed_and_slow_requests_are_refused() {
    let h = Harness::new("sock-limits", &format!("[service]\nrequest_timeout_ms = 300\n{POLICY}"));
    let r = running(&h, "limits");
    let too_large = raw(&r, &u32::MAX.to_be_bytes());
    assert_eq!(too_large.error.unwrap().code, "too_large");
    let mut garbage = 7u32.to_be_bytes().to_vec();
    garbage.extend_from_slice(b"{nope}}");
    assert_eq!(raw(&r, &garbage).error.unwrap().code, "malformed");
    // A header promising more than ever arrives.
    let slow = raw(&r, &100u32.to_be_bytes());
    assert_eq!(slow.error.unwrap().code, "timeout");
    // The service still serves.
    assert!(request(&r, Verb::Health, Value::Null).is_ok());
    r.stop();
}

#[test]
fn connections_past_the_limit_are_refused_as_busy() {
    let h = Harness::new(
        "sock-busy",
        &format!("[service]\nmax_connections = 1\nrequest_timeout_ms = 3000\n{POLICY}"),
    );
    let r = running(&h, "busy");
    let idle = UnixStream::connect(&r.socket).unwrap();
    std::thread::sleep(Duration::from_millis(200));
    match request(&r, Verb::Health, Value::Null) {
        Err(CallError::Refused(refusal)) => assert_eq!(refusal.code, "busy"),
        other => panic!("{other:?}"),
    }
    drop(idle);
    r.stop();
}

#[test]
fn binding_never_replaces_a_live_service_or_another_file() {
    let h = Harness::new("sock-bind", POLICY);
    let r = running(&h, "bind");
    let again = start(Options {
        dir: h.state.clone(),
        socket: r.socket.clone(),
        executor_command: "ctx endpoint exec".into(),
    });
    assert!(again.unwrap_err().contains("already listening"));
    let file = r.socket.with_file_name("plain");
    std::fs::write(&file, "x").unwrap();
    let onto_file = start(Options {
        dir: h.state.clone(),
        socket: file,
        executor_command: "ctx endpoint exec".into(),
    });
    assert!(onto_file.unwrap_err().contains("not a socket"));
    let open = socket_dir("open");
    std::fs::set_permissions(&open, std::fs::Permissions::from_mode(0o777)).unwrap();
    let in_open_dir = start(Options {
        dir: h.state.clone(),
        socket: open.join("s.sock"),
        executor_command: "ctx endpoint exec".into(),
    });
    assert!(in_open_dir.unwrap_err().contains("writable by other users"));
    r.stop();
}

#[test]
fn the_client_refuses_a_socket_others_could_have_replaced() {
    let h = Harness::new("sock-trust", POLICY);
    let r = running(&h, "trust");
    let dir = r.socket.parent().unwrap().to_path_buf();
    std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(0o777)).unwrap();
    assert!(matches!(
        request(&r, Verb::Health, Value::Null),
        Err(CallError::Untrusted(_))
    ));
    std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(0o700)).unwrap();
    assert!(request(&r, Verb::Health, Value::Null).is_ok());
    assert_eq!(
        call(
            &dir.join("missing.sock"),
            &Request::new(Verb::Health, Value::Null, now()),
            WAIT
        ),
        Err(CallError::Absent)
    );
    r.stop();
}

#[test]
fn claims_survive_a_restart_and_are_recovered_by_the_next_service() {
    let h = Harness::new("sock-restart", POLICY);
    let r = running(&h, "restart");
    let socket = r.socket.clone();
    let event = h.event("PreToolUse", "Bash", json!({"command": "git push origin main"}), "t1");
    let answer = request(&r, Verb::Hook, hook_body(&h, event)).unwrap();
    assert!(!answer["stdout"].as_str().unwrap().contains("\"deny\""), "{answer}");
    r.stop();
    assert!(!socket.exists(), "a stopped service removes its socket");
    let r = start(Options {
        dir: h.state.clone(),
        socket,
        executor_command: "ctx endpoint exec".into(),
    })
    .unwrap();
    let store = crate::store::Store::new(h.state.clone());
    assert_eq!(store.operations().len(), 1, "the claim outlived the service");
    // The next service's sweep resolves it (held under a managed profile, which the
    // cross-user test covers; dropped under `individual`).
    r.service.tick(now() + 7200);
    assert_eq!(store.operations().len(), 0, "the sweep resolved the claim");
    r.stop();
}

#[test]
fn concurrent_deliveries_of_one_event_claim_once() {
    let h = Harness::new("sock-concurrent", POLICY);
    let r = running(&h, "concurrent");
    let push = h.event(
        "PreToolUse",
        "Bash",
        json!({"command": "git push origin main"}),
        "t-same",
    );
    let bodies: Vec<Value> = (0..24)
        .map(|i| {
            let event = if i % 2 == 0 {
                push.clone()
            } else {
                h.event("PreToolUse", "Bash", json!({"command": "ls"}), &format!("ls{i}"))
            };
            hook_body(&h, event)
        })
        .collect();
    let answers: Vec<Value> = std::thread::scope(|scope| {
        let handles: Vec<_> = bodies
            .into_iter()
            .map(|body| {
                let r = &r;
                scope.spawn(move || request(r, Verb::Hook, body).unwrap())
            })
            .collect();
        handles.into_iter().map(|t| t.join().unwrap()).collect()
    });
    assert_eq!(answers.len(), 24);
    let pushes: Vec<&Value> = answers.iter().step_by(2).collect();
    assert!(pushes.iter().all(|a| *a == pushes[0]), "one answer for one event");
    assert_eq!(crate::store::Store::new(h.state.clone()).operations().len(), 1);
    r.stop();
}

#[test]
fn shutdown_stops_the_service() {
    let h = Harness::new("sock-stop", POLICY);
    let r = running(&h, "stop");
    assert_eq!(request(&r, Verb::Shutdown, Value::Null).unwrap()["stopping"], true);
    let socket = r.socket.clone();
    r.stop();
    assert!(!socket.exists());
}
