//! The executor's dispatch, from the 5 December review: a ticket is an execution
//! grant only for what is still authorized when it runs. Each refusal has an allowed
//! counterpart.

use serde_json::{Value, json};

use crate::engine::tests::Harness;
use crate::engine::{PolicySource, now};
use crate::executor::{Outcome, Ticket};
use crate::store::{Approval, Hold, Store, read_json};

const ROUTED: &str = "[executor]\nroute = \"shell\"\n[roots]\npermitted = [\"{repo}\"]\n";

/// Proposes `command` and returns the ticket the hook issued, with its file.
fn propose(h: &Harness, command: &str) -> (String, Ticket) {
    let (_, out) = h.pre("Bash", json!({"command": command, "description": "probe"}));
    let rewritten = out["hookSpecificOutput"]["updatedInput"]["command"]
        .as_str()
        .unwrap_or_else(|| panic!("not routed: {out}"))
        .to_string();
    let id = rewritten.rsplit(' ').next().unwrap().to_string();
    let ticket: Ticket = read_json(&h.state.join("tickets").join(format!("{id}.json")))
        .unwrap()
        .unwrap();
    (id, ticket)
}

fn approve(h: &Harness, digest: &str) {
    Store::new(h.state.clone())
        .approve(&Approval {
            action_digest: digest.into(),
            granted_by: "dev".into(),
            granted_at: now(),
            expires_at: now() + 600,
            // A new grant each time: an identical one counts as already used.
            note: format!("{:?}", std::time::SystemTime::now()),
            session_id: None,
            covers: None,
            kid: None,
            signature: None,
        })
        .unwrap();
}

fn refused(outcome: &Outcome, containing: &str) -> bool {
    matches!(outcome, Outcome::Refused { reason } if reason.contains(containing))
}

#[test]
fn a_ticket_for_an_action_under_review_needs_a_contextos_approval() {
    let h = Harness::new("dispatch-review", ROUTED);
    let outside = h.home.join("outside.txt");
    let command = format!("echo x > '{}'", outside.display());
    let (id, ticket) = propose(&h, &command);
    assert!(ticket.review && !ticket.approved);
    // Invoking the executor is not consent.
    let executed = h.endpoint().execute(&id, now());
    assert!(refused(&executed.outcome, "approval"), "{:?}", executed.outcome);
    assert!(!outside.exists());
    let journal = std::fs::read_to_string(h.state.join("sessions/s1/journal.jsonl")).unwrap();
    assert!(journal.contains("\"kind\":\"dispatch\"") && journal.contains("approval_required"));

    // Approved after the ticket was issued: it runs once, and uses the approval.
    let (id, ticket) = propose(&h, &command);
    approve(&h, &ticket.action_digest);
    assert_eq!(h.endpoint().execute(&id, now()).outcome, Outcome::Completed { code: 0 });
    assert!(outside.exists());
    std::fs::remove_file(&outside).unwrap();
    let (id, _) = propose(&h, &command);
    assert!(refused(&h.endpoint().execute(&id, now()).outcome, "approval"));
    assert!(!outside.exists());

    // Approved before the proposal: the hook used it and the ticket carries it.
    approve(&h, &ticket.action_digest);
    let (id, ticket) = propose(&h, &command);
    assert!(ticket.grant.is_some() && !ticket.review && !ticket.approved);
    assert_eq!(h.endpoint().execute(&id, now()).outcome, Outcome::Completed { code: 0 });
}

#[test]
fn one_approval_runs_exactly_one_of_two_concurrent_tickets() {
    let h = Harness::new("dispatch-race", ROUTED);
    let outside = h.home.join("race.txt");
    let command = format!("echo x >> '{}'", outside.display());
    let (a, ticket) = propose(&h, &command);
    let (b, _) = propose(&h, &command);
    approve(&h, &ticket.action_digest);
    let (ea, eb) = (h.endpoint(), h.endpoint());
    let ta = std::thread::spawn(move || ea.execute(&a, now()).outcome);
    let tb = std::thread::spawn(move || eb.execute(&b, now()).outcome);
    let outcomes = [ta.join().unwrap(), tb.join().unwrap()];
    let completed = outcomes
        .iter()
        .filter(|o| **o == Outcome::Completed { code: 0 })
        .count();
    assert_eq!(completed, 1, "{outcomes:?}");
    assert_eq!(std::fs::read_to_string(&outside).unwrap().lines().count(), 1);
}

#[test]
fn dispatch_applies_the_policy_source_in_force() {
    let h = Harness::new("dispatch-source", ROUTED);
    let command = "echo ok > in.txt";
    // The allowed counterpart.
    let (id, ticket) = propose(&h, command);
    assert!(!ticket.review);
    assert_eq!(h.endpoint().execute(&id, now()).outcome, Outcome::Completed { code: 0 });

    let (id, _) = propose(&h, command);
    let mut endpoint = h.endpoint();
    endpoint.source = PolicySource::Invalid {
        reason: "bundle signature".into(),
    };
    assert!(refused(&endpoint.execute(&id, now()).outcome, "policy_invalid"));

    let (id, _) = propose(&h, command);
    let mut endpoint = h.endpoint();
    endpoint.source = PolicySource::Signed {
        bundle_digest: "sha256:00".into(),
        issuer: "platform".into(),
        kid: "k1".into(),
        valid_until: u64::MAX,
        offline_verdict: crate::policy::Verdict::Deny,
        suspended: true,
    };
    assert!(refused(&endpoint.execute(&id, now()).outcome, "fleet_suspended"));
}

#[test]
fn a_reloaded_policy_refuses_tickets_issued_under_the_previous_one() {
    let h = Harness::new("dispatch-reload", ROUTED);
    let command = "echo ok > in.txt";
    let (id, _) = propose(&h, command);
    // An unreadable policy on disk: the endpoint fails closed with the defaults.
    std::fs::write(h.state.join("policy.toml"), "[rules]\nnot_a_rule = 1\n").unwrap();
    assert!(refused(&h.endpoint().execute(&id, now()).outcome, "policy changed"));
    // A valid but different policy.
    std::fs::write(h.state.join("policy.toml"), ROUTED).unwrap();
    let (id, _) = propose(&h, command);
    std::fs::write(
        h.state.join("policy.toml"),
        format!("{ROUTED}[git]\nskip_hooks = \"deny\"\n"),
    )
    .unwrap();
    assert!(refused(&h.endpoint().execute(&id, now()).outcome, "policy changed"));
}

#[test]
fn a_hold_recorded_after_the_proposal_refuses_the_ticket() {
    let h = Harness::new("dispatch-hold", &format!("{ROUTED}{}", crate::engine::tests::POLICY));
    let (id, ticket) = propose(&h, "kubectl --context staging-eu apply -f k8s/");
    assert!(!ticket.targets.is_empty() && !ticket.review);
    Store::new(h.state.clone())
        .hold(&Hold {
            id: "hold-1".into(),
            session_id: "other".into(),
            action_digest: "sha256:other".into(),
            targets: ticket.targets.clone(),
            reason: "interrupted".into(),
            at: now(),
            operation: None,
        })
        .unwrap();
    let executed = h.endpoint().execute(&id, now());
    assert!(
        refused(&executed.outcome, "prior_outcome_unknown"),
        "{:?}",
        executed.outcome
    );
}

#[test]
fn the_executor_command_is_not_wrapped_in_another_ticket() {
    let h = Harness::new("dispatch-recursion", ROUTED);
    let (_, out) = h.pre("Bash", json!({"command": "ctx endpoint exec --ticket tkt_123"}));
    assert_eq!(out["hookSpecificOutput"]["updatedInput"], Value::Null, "{out}");
    let (_, out) = h.pre("Bash", json!({"command": "echo ok"}));
    assert_ne!(out["hookSpecificOutput"]["updatedInput"], Value::Null);
}

/// The proposal of `command` at `at`, as the hook answers it.
fn propose_at(h: &Harness, command: &str, id: &str, at: u64) -> Value {
    let event = h.event("PreToolUse", "Bash", json!({"command": command}), id);
    let answer = crate::hook::claude_code(&h.endpoint(), &event, at);
    serde_json::from_str(&answer.stdout).unwrap_or(Value::Null)
}

#[test]
fn an_executor_that_dies_after_the_claim_leaves_a_hold() {
    let policy = |timeout: u64| {
        format!(
            "{}{}",
            ROUTED.replace("[roots]", &format!("timeout_secs = {timeout}\n[roots]")),
            crate::engine::tests::POLICY
        )
    };
    for (timeout, later, held) in [(600, 16 * 60, true), (600, 5 * 60, false), (1800, 16 * 60, false)] {
        let h = Harness::new(&format!("dispatch-crash-{timeout}-{later}"), &policy(timeout));
        let command = "kubectl --context staging-eu apply -f k8s/";
        let (id, ticket) = propose(&h, command);
        assert!(!ticket.targets.is_empty() && !ticket.review);
        // Claimed and authorized; the executor dies before the command reports back.
        h.endpoint().claim(&id, now()).unwrap();
        assert!(refused(&h.endpoint().execute(&id, now()).outcome, "already used"));
        let out = propose_at(&h, command, "t2", now() + later);
        let holds = Store::new(h.state.clone()).holds();
        // A routed command is always put to Claude Code as `ask`; the reason says why.
        let reason = out["hookSpecificOutput"]["permissionDecisionReason"]
            .as_str()
            .unwrap_or_default();
        if held {
            // Not before an executor run could have timed out; then the repeat asks.
            assert!(holds.iter().any(|h| h.reason == "no outcome reported"), "{holds:?}");
            assert!(reason.contains("prior_outcome_unknown"), "{out}");
        } else {
            // Still within the run's deadline: the claim stands and the repeat waits.
            assert_eq!(holds.len(), 0, "{timeout} {later}: {holds:?}");
            assert!(reason.contains("operation_in_progress"), "{out}");
        }
    }
}

#[test]
fn a_dispatch_that_cannot_be_recorded_does_not_run() {
    use std::os::unix::fs::PermissionsExt;
    let h = Harness::new("dispatch-unrecorded", ROUTED);
    let (id, _) = propose(&h, "echo ok > in.txt");
    let session = h.state.join("sessions/s1");
    std::fs::set_permissions(&session, std::fs::Permissions::from_mode(0o500)).unwrap();
    // Permissions do not bind root; nothing to show there.
    let bound = std::fs::write(session.join("probe"), "").is_err();
    let executed = h.endpoint().execute(&id, now());
    std::fs::set_permissions(&session, std::fs::Permissions::from_mode(0o700)).unwrap();
    if bound {
        assert!(
            refused(&executed.outcome, "could not record the dispatch"),
            "{:?}",
            executed.outcome
        );
        assert!(!h.repo.join("in.txt").exists());
    }
    // Recorded, the same command runs.
    let (id, _) = propose(&h, "echo ok > in.txt");
    assert_eq!(h.endpoint().execute(&id, now()).outcome, Outcome::Completed { code: 0 });
    assert!(h.repo.join("in.txt").exists());
}

#[test]
fn a_failed_consequential_call_is_held_not_confirmed() {
    let h = Harness::new("hook-failure", crate::engine::tests::POLICY);
    let command = "kubectl --context staging-eu apply -f k8s/";
    let store = Store::new(h.state.clone());
    propose_at(&h, command, "f1", now());
    assert_eq!(store.operations().len(), 1, "claimed before it runs");
    let mut event = h.event("PostToolUseFailure", "Bash", json!({"command": command}), "f1");
    event["error"] = json!("Exit code 1\nerror: the server could not find the requested resource");
    let answer = crate::hook::claude_code(&h.endpoint(), &event, now());
    assert_eq!(answer.stdout, "");
    // An exit code does not say what the command changed before it failed.
    assert_eq!(store.operations().len(), 0);
    let holds = store.holds();
    assert_eq!(holds.len(), 1, "{holds:?}");
    assert!(holds[0].reason.contains("failed"), "{holds:?}");
    let out = propose_at(&h, command, "f2", now());
    let reason = out["hookSpecificOutput"]["permissionDecisionReason"]
        .as_str()
        .unwrap_or_default();
    assert!(reason.contains("prior_outcome_unknown"), "{out}");
    let journal = std::fs::read_to_string(h.state.join("sessions/s1/journal.jsonl")).unwrap();
    assert!(journal.contains("\"failed\":true"), "{journal}");
}
