//! Edge cases of the operation ledger and grants found by an independent review of
//! the fix: background runs, accepted asks, holds racing claims, revocation by
//! digest, per-session reviews, legacy pending actions, unreadable holds, foreign
//! tickets.

use serde_json::json;

use crate::engine::now;
use crate::engine::tests::{Harness, POLICY};
use crate::grant_tests::{answer, approve, digest, reason};
use crate::ledger::{Conflict, Operation, OperationState, Via, operation_id};
use crate::store::{Hold, Store, read_json, write_json};

const ROUTED: &str = "[executor]\nroute = \"shell\"\n[roots]\npermitted = [\"{repo}\"]\n";
const DEPLOY: &str = "kubectl --context staging-eu apply -f k8s/";

#[test]
fn a_background_run_keeps_its_claim_until_its_deadline() {
    let h = Harness::new("edge-background", POLICY);
    let store = Store::new(h.state.clone());
    let input = json!({"command": DEPLOY, "run_in_background": true});
    let mut event = h.event("PreToolUse", "Bash", input.clone(), "bg");
    event["session_id"] = json!("s1");
    let _ = crate::hook::claude_code(&h.endpoint(), &event, now());
    // The call returns at once; the deployment is still running.
    h.post("Bash", input, json!({"stdout": "", "stderr": ""}), "bg");
    let ops = store.operations();
    assert_eq!(ops.len(), 1);
    assert!(ops[0].detached);
    let out = answer(&h, DEPLOY, "s2", "x", now());
    assert!(reason(&out).contains("operation_in_progress"), "{out}");
    assert_eq!(store.recover(now() + 3600).unwrap().len(), 1, "held at its deadline");
}

#[test]
fn the_executor_claim_is_not_settled_by_the_agents_report() {
    let h = Harness::new("edge-executor-owned", &format!("{ROUTED}{POLICY}"));
    let store = Store::new(h.state.clone());
    let out = answer(&h, DEPLOY, "s1", "t1", now());
    let command = out["hookSpecificOutput"]["updatedInput"]["command"]
        .as_str()
        .unwrap()
        .to_string();
    let ticket = command.rsplit(' ').next().unwrap().to_string();
    h.endpoint().claim(&ticket, now()).unwrap();
    // The agent's report of `ctx endpoint exec` arrives while the executor runs.
    let mut event = h.event("PostToolUse", "Bash", json!({"command": command}), "t1");
    event["tool_response"] = json!({"stdout": "", "stderr": ""});
    let _ = crate::hook::claude_code(&h.endpoint(), &event, now());
    let ops = store.operations();
    assert_eq!(ops.len(), 1, "the executor owns its claim");
    assert_eq!(ops[0].via, Via::Executor);
}

#[test]
fn an_accepted_ask_is_claimed_and_a_declined_one_is_dropped() {
    let h = Harness::new("edge-ask", POLICY);
    let store = Store::new(h.state.clone());
    let push = "git push origin main";
    let out = answer(&h, push, "s1", "a", now());
    assert_eq!(out["hookSpecificOutput"]["permissionDecision"], "ask");
    let ops = store.operations();
    assert!(ops.len() == 1 && ops[0].asked, "{ops:?}");
    // Another session's push to the same branch waits for it.
    let out = answer(&h, push, "s2", "b", now());
    assert!(reason(&out).contains("operation_in_progress"), "{out}");
    // The same session proposing it again supersedes the unanswered one.
    let out = answer(&h, push, "s1", "c", now());
    assert_eq!(out["hookSpecificOutput"]["permissionDecision"], "ask", "{out}");
    // Accepted at the prompt, the push fails: it is held.
    let mut event = h.event("PostToolUseFailure", "Bash", json!({"command": push}), "c");
    event["error"] = json!("Exit code 1");
    let _ = crate::hook::claude_code(&h.endpoint(), &event, now());
    assert_eq!(store.holds().len(), 1);
    assert_eq!(store.operations().len(), 0, "the superseded proposal is gone too");

    // A declined prompt reports nothing: at its deadline the claim is dropped.
    let h = Harness::new("edge-ask-declined", POLICY);
    let store = Store::new(h.state.clone());
    let _ = answer(&h, push, "s3", "d", now());
    assert_eq!(store.operations().len(), 1);
    assert_eq!(store.recover(now() + 3600).unwrap().len(), 0, "dropped, not held");
    assert_eq!(store.operations().len(), 0);
}

#[test]
fn a_hold_written_after_a_decision_read_holds_refuses_its_claim() {
    let h = Harness::new("edge-hold-race", POLICY);
    let store = Store::new(h.state.clone());
    store
        .hold(&Hold {
            id: "hold-race".into(),
            session_id: "s0".into(),
            action_digest: "sha256:x".into(),
            targets: vec!["staging-eu".into()],
            reason: "interrupted".into(),
            at: now(),
            operation: None,
        })
        .unwrap();
    let op = Operation {
        id: operation_id("s1", "a"),
        session_id: "s1".into(),
        tool_call_id: "a".into(),
        action_digest: "sha256:y".into(),
        targets: vec!["staging-eu".into()],
        labels: Vec::new(),
        exclusive: vec!["staging-eu".into()],
        via: Via::Hook,
        state: OperationState::Claimed,
        claimed_at: now(),
        deadline: now() + 60,
        lease: None,
        grant: None,
        detached: false,
        asked: false,
        silence_holds: false,
        attempt: String::new(),
        generation: 0,
        derived_id: false,
    };
    assert!(matches!(
        store.claim_operation(&op, false).unwrap(),
        Err(Conflict::Held(_))
    ));
}

#[test]
fn revoking_an_action_digest_stops_a_grant_already_issued() {
    let h = Harness::new("edge-revoke-digest", ROUTED);
    let path = h.home.join("revoke.txt");
    let command = format!("echo x >> '{}'", path.display());
    approve(&h, &digest(&h, &command), now() + 600, None);
    let out = answer(&h, &command, "s1", "a", now());
    let ticket = out["hookSpecificOutput"]["updatedInput"]["command"]
        .as_str()
        .unwrap()
        .rsplit(' ')
        .next()
        .unwrap()
        .to_string();
    Store::new(h.state.clone())
        .revoke(&digest(&h, &command), "security", now())
        .unwrap();
    let executed = h.endpoint().execute(&ticket, now());
    assert!(
        matches!(&executed.outcome, crate::executor::Outcome::Refused { reason } if reason.contains("revoked")),
        "{:?}",
        executed.outcome
    );
    assert!(!path.exists());
}

#[test]
fn each_session_keeps_its_own_review() {
    let h = Harness::new("edge-reviews", POLICY);
    let push = "git push origin main";
    let _ = answer(&h, push, "s1", "a", now());
    // s1's push reports back before s2 proposes the same push.
    let mut event = h.event("PostToolUse", "Bash", json!({"command": push}), "a");
    event["tool_response"] = json!({"stdout": ""});
    let _ = crate::hook::claude_code(&h.endpoint(), &event, now());
    let _ = answer(&h, push, "s2", "b", now());
    let mut sessions: Vec<String> = Store::new(h.state.clone())
        .reviews(&digest(&h, push))
        .into_iter()
        .map(|r| r.session_id)
        .collect();
    sessions.sort();
    assert_eq!(sessions, ["s1", "s2"]);
}

#[test]
fn pending_actions_from_before_the_ledger_are_recovered_from_any_session() {
    let h = Harness::new("edge-legacy", POLICY);
    let long_ago = now() - 7200;
    let legacy = h.state.join("sessions/old/state.json");
    write_json(
        &legacy,
        &json!({"session_id": "old", "started_at": long_ago, "pending": [
            {"tool_call_id": "p1", "action_digest": "sha256:old", "targets": ["staging-eu"], "at": long_ago}
        ]}),
    )
    .unwrap();
    // A different session's decision migrates and recovers it.
    let out = answer(&h, DEPLOY, "s2", "a", now());
    assert!(reason(&out).contains("prior_outcome_unknown"), "{out}");
    let holds = Store::new(h.state.clone()).holds();
    assert_eq!(holds.len(), 1);
    assert_eq!(holds[0].session_id, "old");
    let state: serde_json::Value = read_json(&legacy).unwrap().unwrap();
    assert_eq!(state["pending"], json!([]));
}

#[test]
fn an_unreadable_hold_fails_the_decision_closed() {
    let h = Harness::new("edge-corrupt-hold", POLICY);
    std::fs::create_dir_all(h.state.join("holds")).unwrap();
    std::fs::write(h.state.join("holds/broken.json"), "{not json").unwrap();
    let out = answer(&h, DEPLOY, "s1", "a", now());
    assert_eq!(out["hookSpecificOutput"]["permissionDecision"], "deny", "{out}");
    std::fs::remove_file(h.state.join("holds/broken.json")).unwrap();
    let out = answer(&h, DEPLOY, "s1", "b", now());
    assert_eq!(
        out["hookSpecificOutput"]["permissionDecision"],
        serde_json::Value::Null,
        "{out}"
    );
}

#[test]
fn a_ticket_runs_only_from_the_session_it_was_issued_to() {
    let h = Harness::new("edge-foreign-ticket", ROUTED);
    let out = answer(&h, "echo ok > in.txt", "s1", "a", now());
    let exec = out["hookSpecificOutput"]["updatedInput"]["command"]
        .as_str()
        .unwrap()
        .to_string();
    let other = answer(&h, &exec, "s2", "b", now());
    assert_eq!(other["hookSpecificOutput"]["permissionDecision"], "deny", "{other}");
    assert!(reason(&other).contains("another session"));
    let own = answer(&h, &exec, "s1", "c", now());
    assert_ne!(own["hookSpecificOutput"]["permissionDecision"], "deny", "{own}");
}

#[test]
fn an_approval_is_not_used_up_by_a_refused_claim() {
    let h = Harness::new("edge-approval-kept", POLICY);
    let push = "git push origin main";
    let store = Store::new(h.state.clone());
    let _ = answer(&h, push, "s1", "a", now());
    let mut event = h.event("PostToolUse", "Bash", json!({"command": push}), "a");
    event["tool_response"] = json!({"stdout": ""});
    event["session_id"] = json!("s1");
    let _ = crate::hook::claude_code(&h.endpoint(), &event, now());
    // s2's push is in flight; s1's approved push must wait, keeping its approval.
    let _ = answer(&h, push, "s2", "b", now());
    approve(&h, &digest(&h, push), now() + 600, None);
    let out = answer(&h, push, "s1", "c", now());
    assert!(reason(&out).contains("operation_in_progress"), "{out}");
    assert!(store.approved(&digest(&h, push), now()), "the approval is still there");
}
