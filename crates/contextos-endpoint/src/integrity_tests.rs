//! Execution integrity: duplicate delivery of one tool event, aliases of one
//! resource, revocation of an action on every route, and permission prompts whose
//! answer the agent never reports.

use serde_json::{Value, json};

use crate::engine::now;
use crate::engine::tests::{Harness, POLICY};
use crate::grant_tests::{answer, approve, digest, reason};
use crate::store::Store;

const ROUTED: &str = "[executor]\nroute = \"shell\"\n[roots]\npermitted = [\"{repo}\"]\n";
const DEPLOY: &str = "kubectl --context staging-eu apply -f k8s/";

fn decision(out: &Value) -> &str {
    out["hookSpecificOutput"]["permissionDecision"]
        .as_str()
        .unwrap_or("allow")
}

fn ticket_of(out: &Value) -> String {
    out["hookSpecificOutput"]["updatedInput"]["command"]
        .as_str()
        .expect("routed to the executor")
        .rsplit(' ')
        .next()
        .unwrap()
        .to_string()
}

/// Proposes `command` from `cwd` in `session`.
fn answer_in(h: &Harness, cwd: &std::path::Path, command: &str, session: &str, id: &str) -> Value {
    let mut event = h.event("PreToolUse", "Bash", json!({"command": command}), id);
    event["session_id"] = json!(session);
    event["cwd"] = json!(cwd);
    let answer = crate::hook::claude_code(&h.endpoint(), &event, now());
    serde_json::from_str(&answer.stdout).unwrap_or(Value::Null)
}

#[test]
fn a_redelivered_tool_event_cannot_dispatch_the_operation_again() {
    let h = Harness::new("integrity-duplicate", &format!("{ROUTED}{POLICY}"));
    let endpoint = h.endpoint();
    let first = ticket_of(&answer(&h, DEPLOY, "s1", "t1", now()));
    endpoint.claim(&first, now()).expect("the first ticket dispatches");
    // The same PreToolUse event arrives again while the deployment runs.
    let again = answer(&h, DEPLOY, "s1", "t1", now());
    if let Some(second) = again["hookSpecificOutput"]["updatedInput"]["command"].as_str() {
        let second = second.rsplit(' ').next().unwrap();
        assert!(
            endpoint.claim(second, now()).is_err(),
            "a second dispatch of one tool call"
        );
    }
    let ops = Store::new(h.state.clone()).operations();
    assert_eq!(ops.len(), 1, "{ops:?}");
    assert_eq!(
        ops[0].via,
        crate::ledger::Via::Executor,
        "the running attempt keeps its claim"
    );
}

#[test]
fn a_refused_duplicate_does_not_settle_the_running_attempt() {
    let h = Harness::new("integrity-fencing", &format!("{ROUTED}{POLICY}"));
    let endpoint = h.endpoint();
    let first = ticket_of(&answer(&h, DEPLOY, "s1", "t1", now()));
    let running = endpoint.claim(&first, now()).unwrap();
    let again = answer(&h, DEPLOY, "s1", "t1", now());
    if let Some(second) = again["hookSpecificOutput"]["updatedInput"]["command"].as_str() {
        let _ = endpoint.claim(second.rsplit(' ').next().unwrap(), now());
    }
    let store = Store::new(h.state.clone());
    assert_eq!(store.operations().len(), 1, "still claimed by the first attempt");
    // The first attempt's own outcome settles it.
    let done = crate::dispatch::Executed {
        outcome: crate::executor::Outcome::Completed { code: 0 },
        stdout: Vec::new(),
        stderr: Vec::new(),
        redacted: 0,
        hold: None,
    };
    let _ = endpoint.finish(&running, done, now());
    assert_eq!(store.operations().len(), 0);
    // A late delivery of the same event after it completed is a replay.
    let late = answer(&h, DEPLOY, "s1", "t1", now());
    if let Some(cmd) = late["hookSpecificOutput"]["updatedInput"]["command"].as_str() {
        assert!(
            endpoint.claim(cmd.rsplit(' ').next().unwrap(), now()).is_err(),
            "replayed after completion"
        );
    } else {
        assert_eq!(decision(&late), "deny", "{late}");
    }
}

#[test]
fn aliases_of_one_repository_share_a_branch_claim() {
    let h = Harness::new("integrity-git-alias", POLICY);
    std::fs::write(
        h.repo.join(".git/config"),
        "[remote \"origin\"]\n\turl = git@github.com:acme/app.git\n[remote \"backup\"]\n\turl = https://GitHub.com/acme/app/\n",
    )
    .unwrap();
    let out = answer(&h, "git push origin feature/login", "s1", "a", now());
    assert_eq!(decision(&out), "allow", "{out}");
    let out = answer(&h, "git push backup feature/login", "s2", "b", now());
    assert!(reason(&out).contains("operation_in_progress"), "{out}");
}

#[test]
fn unrelated_repositories_with_the_same_remote_name_do_not_conflict() {
    let h = Harness::new("integrity-git-distinct", POLICY);
    let other = h.home.join("src/other");
    std::fs::create_dir_all(other.join(".git")).unwrap();
    std::fs::write(other.join(".git/HEAD"), "ref: refs/heads/feature/login\n").unwrap();
    std::fs::write(
        other.join(".git/config"),
        "[remote \"origin\"]\n\turl = git@github.com:acme/other.git\n",
    )
    .unwrap();
    let out = answer(&h, "git push origin feature/login", "s1", "a", now());
    assert_eq!(decision(&out), "allow", "{out}");
    let out = answer_in(&h, &other, "git push origin feature/login", "s2", "b");
    assert_eq!(decision(&out), "allow", "{out}");
    // A different branch of the same repository does not conflict either.
    let out = answer(&h, "git push origin feature/other", "s3", "c", now());
    assert_eq!(decision(&out), "allow", "{out}");
}

#[test]
fn kubernetes_contexts_of_one_cluster_share_a_claim() {
    let h = Harness::new("integrity-kube-alias", POLICY);
    std::fs::write(
        h.home.join(".kube/config"),
        "apiVersion: v1\nclusters:\n- cluster:\n    server: https://k8s.staging.example:6443\n  name: staging\n- cluster:\n    server: https://k8s.other.example:6443\n  name: other\ncontexts:\n- context:\n    cluster: staging\n    user: dev\n  name: staging-eu\n- context:\n    cluster: staging\n    user: ops\n  name: staging-ops\n- context:\n    cluster: other\n    user: dev\n  name: staging-other\ncurrent-context: staging-eu\nkind: Config\n",
    )
    .unwrap();
    let out = answer(&h, "kubectl --context staging-eu apply -f k8s/", "s1", "a", now());
    assert_eq!(decision(&out), "allow", "{out}");
    let out = answer(&h, "kubectl --context staging-ops apply -f k8s/", "s2", "b", now());
    assert!(reason(&out).contains("operation_in_progress"), "same cluster: {out}");
    let out = answer(&h, "kubectl --context staging-other apply -f k8s/", "s3", "c", now());
    assert_eq!(decision(&out), "allow", "another cluster: {out}");
}

#[test]
fn revoking_an_action_voids_its_unused_approval_on_the_hook_route() {
    let h = Harness::new("integrity-revoke-hook", POLICY);
    let push = "git push origin main";
    let _ = answer(&h, push, "s1", "a", now());
    approve(&h, &digest(&h, push), now() + 600, None);
    let store = Store::new(h.state.clone());
    store.revoke(&digest(&h, push), "security", now()).unwrap();
    let out = answer(&h, push, "s1", "b", now());
    assert_eq!(decision(&out), "ask", "the revoked approval no longer counts: {out}");
    // A person approving the action again after the revocation is a new decision.
    let again = crate::approval::Approval {
        granted_at: now() + 1,
        ..approve(&h, &digest(&h, push), now() + 600, None)
    };
    store.approve(&again).unwrap();
    let mut later = h.event("PreToolUse", "Bash", json!({"command": push}), "c");
    later["session_id"] = json!("s1");
    let out = crate::hook::claude_code(&h.endpoint(), &later, now() + 2);
    assert!(out.stdout.is_empty(), "a new approval counts: {}", out.stdout);
}

#[test]
fn a_revoked_action_has_no_approval_on_any_route() {
    // The hook, the executor's fresh lookup and grant issuance all read approvals
    // through `approval_for`; grants are checked again at dispatch
    // (`revoking_an_action_digest_stops_a_grant_already_issued`).
    let h = Harness::new("integrity-revoke-lookup", POLICY);
    let push = "git push origin main";
    approve(&h, &digest(&h, push), now() + 600, None);
    let store = Store::new(h.state.clone());
    assert!(store.approved(&digest(&h, push), now()));
    store.revoke(&digest(&h, push), "security", now()).unwrap();
    assert!(!store.approved(&digest(&h, push), now()));
    assert!(store.approval_for(&digest(&h, push), None, now()).is_none());
}

#[test]
fn an_unanswered_permission_prompt_is_held_in_a_managed_deployment() {
    let h = Harness::new("integrity-ask-managed", &format!("profile = \"managed\"\n{POLICY}"));
    let store = Store::new(h.state.clone());
    let out = answer(&h, "git push origin main", "s1", "a", now());
    assert_eq!(decision(&out), "ask", "{out}");
    // Claude Code reports nothing when a prompt is declined, or when an accepted
    // command's outcome is lost: neither can be told apart from the other.
    let held = store.recover(now() + 3600).unwrap();
    assert_eq!(held.len(), 1, "held, not dropped");
    assert!(held[0].reason.contains("permission"), "{:?}", held[0]);
    let out = answer(&h, "git push origin main", "s2", "b", now() + 3600);
    assert_eq!(decision(&out), "deny", "{out}");
}

#[test]
fn an_unanswered_permission_prompt_is_dropped_for_an_individual() {
    let h = Harness::new("integrity-ask-individual", POLICY);
    let store = Store::new(h.state.clone());
    let _ = answer(&h, "git push origin main", "s1", "a", now());
    assert_eq!(
        store.recover(now() + 3600).unwrap().len(),
        0,
        "the documented weaker guarantee"
    );
}

#[test]
fn two_tickets_for_one_tool_call_racing_to_dispatch_run_once() {
    let h = Harness::new("integrity-race", &format!("{ROUTED}{POLICY}"));
    let first = ticket_of(&answer(&h, DEPLOY, "s1", "t1", now()));
    let second = ticket_of(&answer(&h, DEPLOY, "s1", "t1", now()));
    assert_ne!(first, second, "the redelivered event got its own ticket");
    let (a, b) = (h.endpoint(), h.endpoint());
    let ta = std::thread::spawn(move || a.claim(&first, now()).is_ok());
    let tb = std::thread::spawn(move || b.claim(&second, now()).is_ok());
    let dispatched = [ta.join().unwrap(), tb.join().unwrap()];
    assert_eq!(dispatched.iter().filter(|d| **d).count(), 1, "{dispatched:?}");
}

#[test]
fn a_stale_attempt_cannot_settle_or_hold_a_newer_one() {
    let h = Harness::new("integrity-stale", &format!("{ROUTED}{POLICY}"));
    let store = Store::new(h.state.clone());
    let _ = answer(&h, DEPLOY, "s1", "t1", now());
    let hook = store.operations().pop().expect("the hook's claim");
    let ticket = ticket_of(&answer(&h, DEPLOY, "s1", "t1", now()));
    h.endpoint().claim(&ticket, now()).unwrap();
    let running = store.operations().pop().unwrap();
    assert_eq!((running.generation, hook.generation), (1, 0));
    // The hook's attempt reports late: it neither settles nor holds the dispatch.
    assert!(
        !store
            .settle_operation(&hook.id, &hook.attempt, "completed", now())
            .unwrap()
    );
    assert!(store.hold_operation(&hook, "late", now()).is_err());
    assert!(!store.name_grant(&hook.id, &hook.attempt, "grant-x").unwrap());
    assert_eq!(store.operations(), std::slice::from_ref(&running));
    assert!(
        store
            .settle_operation(&running.id, &running.attempt, "completed", now())
            .unwrap()
    );
    assert_eq!(store.terminal(&running.id).unwrap().outcome, "completed");
}

#[test]
fn a_revocation_racing_dispatch_never_lets_a_revoked_approval_run_unnoticed() {
    // Either the dispatch sees the revocation and refuses, or it ran first and the
    // journal shows the grant it redeemed before the revocation was recorded.
    for round in 0..8 {
        let h = Harness::new(&format!("integrity-revoke-race-{round}"), ROUTED);
        let path = h.home.join("out.txt");
        let command = format!("echo x >> '{}'", path.display());
        let out = answer(&h, &command, "s1", "a", now());
        assert_eq!(decision(&out), "ask", "{out}");
        approve(&h, &digest(&h, &command), now() + 600, Some("s1"));
        let ticket = ticket_of(&answer(&h, &command, "s1", "b", now()));
        let endpoint = h.endpoint();
        let store = Store::new(h.state.clone());
        let d = digest(&h, &command);
        let revoker = std::thread::spawn(move || store.revoke(&d, "security", now()).unwrap());
        let executed = endpoint.execute(&ticket, now());
        revoker.join().unwrap();
        let ran = path.exists();
        let refused = matches!(&executed.outcome, crate::executor::Outcome::Refused { .. });
        assert!(ran != refused, "round {round}: {:?}", executed.outcome);
        // Whichever way it went, the action stays revoked for what comes next.
        assert!(!Store::new(h.state.clone()).approved(&digest(&h, &command), now()));
    }
}

#[test]
fn a_late_outcome_does_not_release_a_held_prompt() {
    let h = Harness::new("integrity-ask-late", &format!("profile = \"managed\"\n{POLICY}"));
    let store = Store::new(h.state.clone());
    let push = "git push origin main";
    let _ = answer(&h, push, "s1", "a", now());
    assert_eq!(store.recover(now() + 3600).unwrap().len(), 1);
    // The command's report arrives after the hold: the hold stays for a person.
    let mut event = h.event("PostToolUse", "Bash", json!({"command": push}), "a");
    event["session_id"] = json!("s1");
    event["tool_response"] = json!({"stdout": ""});
    let _ = crate::hook::claude_code(&h.endpoint(), &event, now() + 3601);
    assert_eq!(store.holds().len(), 1);
    // And the same event delivered again is refused (the hold refuses it first).
    let out = answer(&h, push, "s1", "a", now() + 3602);
    assert_eq!(decision(&out), "deny", "{out}");
    assert_eq!(
        store.terminal(&crate::ledger::operation_id("s1", "a")).unwrap().outcome,
        "held"
    );
}

#[test]
fn finished_tool_calls_are_forgotten_after_the_retention_period() {
    let h = Harness::new("integrity-prune", POLICY);
    let store = Store::new(h.state.clone());
    let _ = answer(&h, DEPLOY, "s1", "a", now());
    let op = store.operations().pop().unwrap();
    assert!(store.settle_operation(&op.id, &op.attempt, "completed", now()).unwrap());
    assert!(store.terminal(&op.id).is_some());
    store.recover(now() + crate::ledger::TERMINAL_KEEP_SECS + 10).unwrap();
    assert!(store.terminal(&op.id).is_none());
}

#[test]
fn aws_profiles_of_one_account_share_a_claim() {
    let h = Harness::new("integrity-aws-alias", POLICY);
    std::fs::create_dir_all(h.home.join(".aws")).unwrap();
    std::fs::write(
        h.home.join(".aws/config"),
        "[profile deploy]\nsso_account_id = 111122223333\nregion = eu-west-1\n[profile ops]\nrole_arn = arn:aws:iam::111122223333:role/ops\nregion = eu-west-1\n[profile sandbox]\nsso_account_id = 999988887777\nregion = eu-west-1\n",
    )
    .unwrap();
    let first = answer(
        &h,
        "aws ecs update-service --profile deploy --cluster web --service api",
        "s1",
        "a",
        now(),
    );
    assert_ne!(decision(&first), "deny", "{first}");
    let alias = answer(
        &h,
        "aws ecs update-service --profile ops --cluster web --service api",
        "s2",
        "b",
        now(),
    );
    assert!(reason(&alias).contains("operation_in_progress"), "{alias}");
    let other = answer(
        &h,
        "aws ecs update-service --profile sandbox --cluster web --service api",
        "s3",
        "c",
        now(),
    );
    assert!(
        !reason(&other).contains("operation_in_progress"),
        "another account: {other}"
    );
}
