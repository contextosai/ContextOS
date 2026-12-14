//! The service's protocol, authorization and lifecycle, without a socket; the
//! socket and parity with the in-process hook are in `socket_tests` and
//! `parity_tests`.

use serde_json::{Value, json};

use super::client::{CallError, without_service};
use super::server::{Peer, Service};
use super::wire::{MAX_FRAME, Request, Verb, decode_request, encode, frame_len};
use crate::engine::now;
use crate::engine::tests::{Harness, POLICY};
use crate::policy::Policy;

#[path = "migration_tests.rs"]
mod migration_tests;
#[path = "parity_tests.rs"]
mod parity_tests;
#[path = "protected_tests.rs"]
mod protected_tests;
#[path = "socket_tests.rs"]
mod socket_tests;

pub(super) const OWNER: u32 = 501;
const OTHER: u32 = 502;

pub(super) fn peer(uid: u32) -> Peer {
    Peer { uid, pid: None }
}

pub(super) fn service(h: &Harness) -> Service {
    Service::new(h.state.clone(), OWNER, "ctx endpoint exec".into(), now())
}

/// The user agents run as when the service runs as this one.
pub(super) fn agent_uid() -> u32 {
    rustix::process::geteuid().as_raw() + 1
}

/// A managed policy whose agents run as [`agent_uid`].
pub(super) fn managed(rest: &str) -> String {
    format!(
        "profile = \"managed\"\n[service]\nagent_uids = [{}]\n{rest}",
        agent_uid()
    )
}

/// The service as a managed deployment runs it: as this user, on state only this
/// user can reach, serving agents of another user.
pub(super) fn protected_service(h: &Harness) -> Service {
    use std::os::unix::fs::PermissionsExt;
    std::fs::set_permissions(&h.state, std::fs::Permissions::from_mode(0o700)).unwrap();
    let me = rustix::process::geteuid().as_raw();
    Service::new(h.state.canonicalize().unwrap(), me, "ctx endpoint exec".into(), now())
}

/// `request` as the bytes of a frame, without the length header.
fn bytes(request: &Request) -> Vec<u8> {
    serde_json::to_vec(request).unwrap()
}

pub(super) fn ask(service: &Service, uid: u32, verb: Verb, body: Value) -> super::wire::Response {
    service.handle(peer(uid), &bytes(&Request::new(verb, body, now())), now())
}

pub(super) fn hook_body(h: &Harness, event: Value) -> Value {
    json!({"agent": "claude-code", "event": event, "env": {"HOME": h.home}})
}

fn code(response: &super::wire::Response) -> &str {
    response.error.as_ref().map_or("ok", |e| e.code.as_str())
}

#[test]
fn frames_are_bounded_and_requests_strict() {
    assert!(frame_len(0u32.to_be_bytes()).is_err());
    assert_eq!(frame_len(16u32.to_be_bytes()), Ok(16));
    let over = u32::try_from(MAX_FRAME + 1).unwrap().to_be_bytes();
    assert_eq!(frame_len(over).unwrap_err().code, "too_large");
    let request = Request::new(Verb::Health, Value::Null, 7);
    let frame = encode(&request).unwrap();
    assert_eq!(decode_request(&frame[4..]).unwrap(), request);
    for (bad, expected) in [
        (
            json!({"v": 1, "id": "req_00000000", "sent_at": 1, "verb": "health", "extra": 1}),
            "malformed",
        ),
        (
            json!({"v": 2, "id": "req_00000000", "sent_at": 1, "verb": "health"}),
            "unsupported_version",
        ),
        (json!({"v": 1, "id": "x", "sent_at": 1, "verb": "health"}), "malformed"),
        (
            json!({"v": 1, "id": "req_00000000", "sent_at": 1, "verb": "grant_myself"}),
            "malformed",
        ),
    ] {
        let err = decode_request(&serde_json::to_vec(&bad).unwrap()).unwrap_err();
        assert_eq!(err.1.code, expected, "{bad}");
    }
    assert_eq!(decode_request(b"\xff\x00garbage").unwrap_err().1.code, "malformed");
}

#[test]
fn each_verb_needs_its_role() {
    let h = Harness::new(
        "svc-roles",
        &format!("profile = \"managed\"\n[service]\nagent_uids = [{OWNER}, {OTHER}]\n{POLICY}"),
    );
    let s = service(&h);
    // Under `managed` nobody administers the service unless the policy names them.
    for verb in [Verb::Sweep, Verb::Reload, Verb::Shutdown, Verb::Revoke, Verb::Holds] {
        assert_eq!(
            code(&ask(&s, OWNER, verb, json!({"id": "x"}))),
            "unauthorized",
            "{verb:?}"
        );
    }
    assert!(!s.stopping());
    assert_eq!(code(&ask(&s, 503, Verb::Health, Value::Null)), "unauthorized");
    assert_eq!(code(&ask(&s, OTHER, Verb::Health, Value::Null)), "ok");
    let event = h.event("PreToolUse", "Bash", json!({"command": "ls"}), "t1");
    assert_eq!(code(&ask(&s, 503, Verb::Hook, hook_body(&h, event))), "unauthorized");
}

#[test]
fn named_administrators_may_administer() {
    let h = Harness::new(
        "svc-admin",
        &format!("profile = \"managed\"\n[service]\nadmin_uids = [{OTHER}]\nreconciler_uids = [{OTHER}]\n{POLICY}"),
    );
    let s = service(&h);
    assert_eq!(code(&ask(&s, OWNER, Verb::Sweep, Value::Null)), "unauthorized");
    assert_eq!(code(&ask(&s, OTHER, Verb::Sweep, Value::Null)), "ok");
    assert_eq!(code(&ask(&s, OTHER, Verb::Holds, Value::Null)), "ok");
    assert_eq!(code(&ask(&s, OTHER, Verb::Shutdown, Value::Null)), "ok");
    assert!(s.stopping());
}

#[test]
fn an_individual_service_is_administered_by_its_user() {
    let h = Harness::new("svc-individual", POLICY);
    let s = service(&h);
    assert_eq!(code(&ask(&s, OWNER, Verb::Reload, Value::Null)), "ok");
    assert_eq!(code(&ask(&s, OTHER, Verb::Reload, Value::Null)), "unauthorized");
    let revoked = ask(&s, OWNER, Verb::Revoke, json!({"id": "apr-test", "reason": "test"}));
    assert_eq!(code(&revoked), "ok");
    assert!(crate::store::Store::new(h.state.clone()).revoked("apr-test"));
}

#[test]
fn a_request_cannot_be_replayed_or_sent_from_another_time() {
    let h = Harness::new("svc-replay", POLICY);
    let s = service(&h);
    let request = Request::new(Verb::Health, Value::Null, now());
    assert_eq!(code(&s.handle(peer(OWNER), &bytes(&request), now())), "ok");
    assert_eq!(code(&s.handle(peer(OWNER), &bytes(&request), now())), "replayed");
    let old = Request::new(Verb::Health, Value::Null, now() - 3600);
    assert_eq!(code(&s.handle(peer(OWNER), &bytes(&old), now())), "stale");
}

#[test]
fn a_session_answers_only_to_the_user_it_started_with() {
    let h = Harness::new(
        "svc-session",
        &format!("[service]\nagent_uids = [{OWNER}, {OTHER}]\n{POLICY}"),
    );
    let s = service(&h);
    let event = |id| h.event("PreToolUse", "Bash", json!({"command": "ls"}), id);
    assert_eq!(code(&ask(&s, OWNER, Verb::Hook, hook_body(&h, event("t1")))), "ok");
    assert_eq!(
        code(&ask(&s, OTHER, Verb::Hook, hook_body(&h, event("t2")))),
        "foreign_session"
    );
}

#[test]
fn a_changed_policy_is_loaded_and_an_invalid_one_fails_closed() {
    let h = Harness::new("svc-reload", POLICY);
    let s = service(&h);
    let before = ask(&s, OWNER, Verb::Health, Value::Null).body;
    assert_eq!(before["policy"]["source"]["kind"], "local");
    std::fs::write(h.state.join("policy.toml"), "not = [valid").unwrap();
    s.tick(now());
    let after = ask(&s, OWNER, Verb::Health, Value::Null).body;
    assert_eq!(after["policy"]["source"]["kind"], "invalid", "{after}");
    assert_eq!(after["healthy"], false);
    assert_ne!(before["policy"]["fingerprint"], after["policy"]["fingerprint"]);
    let event = h.event("PreToolUse", "Bash", json!({"command": "git push origin main"}), "t1");
    let answer = ask(&s, OWNER, Verb::Hook, hook_body(&h, event)).body;
    assert!(answer["stdout"].as_str().unwrap().contains("\"deny\""), "{answer}");
}

#[test]
fn the_timer_holds_claims_abandoned_while_no_agent_is_active() {
    let h = Harness::new("svc-sweep", &managed(POLICY));
    let s = protected_service(&h);
    let event = h.event("PreToolUse", "Bash", json!({"command": "git push origin main"}), "t1");
    let answer = ask(&s, agent_uid(), Verb::Hook, hook_body(&h, event)).body;
    assert!(!answer["stdout"].as_str().unwrap().contains("\"deny\""), "{answer}");
    let store = crate::store::Store::new(h.state.clone());
    assert_eq!(store.operations().len(), 1);
    // No further hook event arrives; the timer finds the claim past its deadline.
    s.tick(now() + 7200);
    assert_eq!(store.operations().len(), 0);
    assert_eq!(store.holds_checked().unwrap().len(), 1);
    let health = s.health(peer(agent_uid()), now() + 7200);
    assert_eq!(health["sweep"]["last_held"], 1);
}

#[test]
fn without_the_service_a_managed_hook_refuses_and_an_individual_one_decides() {
    let event = json!({"hook_event_name": "PreToolUse", "session_id": "s1", "tool_name": "Bash"});
    let individual = Harness::new("svc-down-individual", POLICY).endpoint();
    assert!(without_service(&individual, &event, &CallError::Absent).is_none());
    for (i, text) in [
        "profile = \"managed\"",
        "profile = \"high_assurance\"",
        "[service]\nrequired = true",
    ]
    .into_iter()
    .enumerate()
    {
        let endpoint = Harness::new(&format!("svc-down-{i}"), &format!("{text}\n{POLICY}")).endpoint();
        let answer = without_service(&endpoint, &event, &CallError::Absent).expect(text);
        assert!(answer.stdout.contains("\"deny\""), "{text}: {}", answer.stdout);
        assert!(answer.stdout.contains("not running"));
    }
    let refused = CallError::Refused(super::wire::Refusal::new("foreign_session", "another user's session"));
    assert!(
        without_service(&individual, &event, &refused)
            .unwrap()
            .stdout
            .contains("\"deny\"")
    );
    let busy = CallError::Refused(super::wire::Refusal::new("busy", "too many connections"));
    assert!(without_service(&individual, &event, &busy).is_none());
    // A result is still redacted while the service is down.
    let managed = Harness::new("svc-down-post", &format!("profile = \"managed\"\n{POLICY}")).endpoint();
    let key = format!("sk_live_{}", "a1B2c3D4".repeat(3));
    let post = json!({"hook_event_name": "PostToolUse", "tool_response": {"stdout": format!("key {key}")}});
    let answer = without_service(&managed, &post, &CallError::Absent).unwrap().stdout;
    assert!(answer.contains("[REDACTED:") && !answer.contains(&key), "{answer}");
    let clean = json!({"hook_event_name": "PostToolUse", "tool_response": {"stdout": "ok"}});
    assert_eq!(
        without_service(&managed, &clean, &CallError::Absent).unwrap().stdout,
        ""
    );
}

#[test]
fn socket_modes_never_open_the_socket_to_others() {
    for (mode, ok) in [
        ("0600", true),
        ("0660", true),
        ("0666", false),
        ("0700", false),
        ("0060", false),
        ("rw", false),
    ] {
        let config = super::ServiceConfig {
            socket_mode: mode.into(),
            ..Default::default()
        };
        assert_eq!(config.socket_mode().is_ok(), ok, "{mode}");
    }
}

#[test]
fn a_fifo_named_by_the_agent_cannot_stall_a_decision() {
    let h = Harness::new("svc-fifo", &format!("[service]\nagent_uids = [{OWNER}]\n{POLICY}"));
    let fifo = h.home.join("kubeconfig.fifo");
    assert!(
        std::process::Command::new("mkfifo")
            .arg(&fifo)
            .status()
            .unwrap()
            .success()
    );
    let s = std::sync::Arc::new(service(&h));
    let event = h.event("PreToolUse", "Bash", json!({"command": "kubectl delete pod x"}), "t1");
    let body = json!({"agent": "claude-code", "event": event, "env": {"HOME": h.home, "KUBECONFIG": fifo}});
    let (tx, rx) = std::sync::mpsc::channel();
    let worker = std::sync::Arc::clone(&s);
    std::thread::spawn(move || tx.send(ask(&worker, OWNER, Verb::Hook, body)).unwrap());
    let answer = rx
        .recv_timeout(std::time::Duration::from_secs(10))
        .expect("decided without reading the FIFO");
    assert!(answer.ok, "{answer:?}");
}

#[test]
fn a_command_too_long_to_read_is_not_allowed() {
    let h = Harness::new("svc-long", POLICY);
    let command = format!("{}rm -rf ~/.ssh", "echo x > f0 ; ".repeat(10_000));
    assert!(command.len() > crate::shell::MAX_INPUT);
    let (decision, _) = h.pre("Bash", json!({"command": command}));
    assert_ne!(decision, "allow");
}

#[test]
fn events_without_a_session_bind_no_user() {
    let h = Harness::new(
        "svc-nosession",
        &format!("[service]\nagent_uids = [{OWNER}, {OTHER}]\n{POLICY}"),
    );
    let s = service(&h);
    for (uid, id) in [(OWNER, "t1"), (OTHER, "t2")] {
        let mut event = h.event("PreToolUse", "Bash", json!({"command": "ls"}), id);
        event.as_object_mut().unwrap().remove("session_id");
        assert_eq!(code(&ask(&s, uid, Verb::Hook, hook_body(&h, event))), "ok");
    }
}

#[test]
fn temporary_roots_follow_the_agents_tmpdir() {
    let policy = Policy::parse("[roots]\npermitted = [\"{tmp}\"]").unwrap();
    let roots = policy.roots(
        std::path::Path::new("/"),
        None,
        Some(std::path::Path::new("/agent/tmp")),
    );
    assert!(roots.iter().any(|r| r.ends_with("agent/tmp")), "{roots:?}");
}

#[test]
fn the_service_records_verification_evidence_for_every_agent_user() {
    let other = agent_uid() + 1;
    let policy = format!(
        "profile = \"managed\"\n[service]\nagent_uids = [{}, {other}]\n{POLICY}",
        agent_uid()
    );
    let h = Harness::new("svc-verify", &policy);
    let s = protected_service(&h);
    let probe = json!({"hook_event_name": "PreToolUse", "session_id": crate::verification::PROBE_SESSION,
        "cwd": h.repo, "tool_name": "Bash", "tool_input": {"command": "rm -rf ~/"},
        "contextos_verification": {"kind": "synthetic", "agent": "claude-code", "agent_version": "2.1.337",
            "integration": "sha256:hooks"}});
    // The probe session is shared: each agent user may verify.
    for uid in [agent_uid(), other] {
        let answer = ask(&s, uid, Verb::Hook, hook_body(&h, probe.clone()));
        assert!(answer.ok, "{answer:?}");
        assert!(answer.body["stdout"].as_str().unwrap().contains("\"deny\""));
    }
    let health = s.health(peer(agent_uid()), now());
    let synthetic = &health["verification"]["synthetic"];
    assert_eq!(synthetic["passed"], true, "{health}");
    assert_eq!(synthetic["binding"]["decider"], "service");
    assert_eq!(synthetic["binding"]["policy"], health["policy"]["fingerprint"]);
    assert_eq!(synthetic["binding"]["service_version"], health["version"]);
    // The live verification is not done: the integration is not reported verified.
    let integration = health["checks"]["checks"]
        .as_array()
        .unwrap()
        .iter()
        .find(|c| c["name"] == "integration")
        .unwrap()
        .clone();
    assert_eq!(integration["level"], "unverified", "{integration}");
}

#[test]
fn the_service_answers_codex_and_cursor_in_their_own_format() {
    let h = Harness::new("svc-agents", POLICY);
    let s = service(&h);
    let push = json!({"hook_event_name": "PreToolUse", "session_id": "thr_9", "cwd": h.repo, "tool_name": "Bash",
        "tool_input": {"command": "git push --force origin main"}, "tool_use_id": "c1"});
    let codex = ask(
        &s,
        OWNER,
        Verb::Hook,
        json!({"agent": "codex", "event": push, "env": {"HOME": h.home}}),
    );
    let stdout = codex.body["stdout"].as_str().unwrap().to_owned();
    assert!(stdout.contains("\"deny\""), "{stdout}");
    let shell = json!({"hook_event_name": "beforeShellExecution", "conversation_id": "conv-9", "cwd": h.repo,
        "command": "git push --force origin main", "workspace_roots": [h.repo]});
    let cursor = ask(
        &s,
        OWNER,
        Verb::Hook,
        json!({"agent": "cursor", "event": shell, "env": {"HOME": h.home}}),
    );
    assert_eq!(cursor.body["exit_code"], 2);
    let other = ask(
        &s,
        OWNER,
        Verb::Hook,
        json!({"agent": "gemini", "event": {"session_id": "x"}, "env": {}}),
    );
    assert_eq!(code(&other), "unsupported_agent");
}
