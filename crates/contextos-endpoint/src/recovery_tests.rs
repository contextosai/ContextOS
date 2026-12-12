//! The operation ledger across sessions, crashes and storage failures (the alpha.26
//! review's P0 finding 3): a claimed consequential operation is visible to every
//! session, an abandoned one becomes a hold without its session returning, and a
//! hold is never silently dropped.

use serde_json::json;

use crate::engine::now;
use crate::engine::tests::{Harness, POLICY};
use crate::executor::{Outcome, Ticket};
use crate::grant_tests::{answer, reason};
use crate::store::{Store, read_json};

const ROUTED: &str = "[executor]\nroute = \"shell\"\n[roots]\npermitted = [\"{repo}\"]\n";
const DEPLOY: &str = "kubectl --context staging-eu apply -f k8s/";

fn routed() -> String {
    format!("{ROUTED}{POLICY}")
}

fn ticket(h: &Harness, session: &str, id: &str) -> (String, Ticket) {
    let out = answer(h, DEPLOY, session, id, now());
    let command = out["hookSpecificOutput"]["updatedInput"]["command"]
        .as_str()
        .unwrap_or_else(|| panic!("not routed: {out}"))
        .to_string();
    let tid = command.rsplit(' ').next().unwrap().to_string();
    let t = read_json(&h.state.join("tickets").join(format!("{tid}.json")))
        .unwrap()
        .unwrap();
    (tid, t)
}

#[test]
fn a_claim_abandoned_before_or_after_dispatch_reaches_another_session() {
    let h = Harness::new("ledger-crash", &routed());
    let store = Store::new(h.state.clone());
    let (id, _) = ticket(&h, "s1", "a");
    // Authorized and claimed; the executor dies before (or while) the command runs.
    h.endpoint().claim(&id, now()).unwrap();
    let ops = store.operations();
    assert_eq!(ops.len(), 1);
    assert_eq!(ops[0].state, crate::ledger::OperationState::Dispatching);
    assert_eq!(ops[0].lease, Some(std::process::id()));

    // Another session, before the run could have timed out: the operation is in progress.
    let out = answer(&h, DEPLOY, "s2", "b", now() + 60);
    assert!(reason(&out).contains("operation_in_progress"), "{out}");
    assert_eq!(store.holds().len(), 0);

    // Another session after the deadline, with s1 never coming back: a hold.
    let out = answer(&h, DEPLOY, "s2", "c", now() + 3600);
    assert!(reason(&out).contains("prior_outcome_unknown"), "{out}");
    let holds = store.holds();
    assert_eq!(holds.len(), 1, "{holds:?}");
    assert_eq!(holds[0].session_id, "s1");
    assert!(holds[0].operation.is_some());
    let journal = std::fs::read_to_string(h.state.join("sessions/s2/journal.jsonl")).unwrap();
    assert!(journal.contains("\"kind\":\"hold\""), "{journal}");
}

#[test]
fn recovery_runs_without_any_session_and_survives_a_restart() {
    let h = Harness::new("ledger-restart", &routed());
    let (id, _) = ticket(&h, "s1", "a");
    h.endpoint().claim(&id, now()).unwrap();
    // A restarted endpoint (a new process over the same state) finds the claim.
    let restarted = h.endpoint();
    assert_eq!(restarted.store.operations().len(), 1);
    assert_eq!(
        restarted.store.recover(now()).unwrap().len(),
        0,
        "not before its deadline"
    );
    let held = restarted.store.recover(now() + 3600).unwrap();
    assert_eq!(held.len(), 1);
    assert_eq!(restarted.store.operations().len(), 0);
    assert_eq!(h.endpoint().store.holds().len(), 1);
}

#[test]
fn two_sessions_proposing_one_exclusive_change_get_one_claim() {
    let h = Harness::new("ledger-race", POLICY);
    let threads: Vec<_> = (0..6)
        .map(|i| {
            let mut event = h.event("PreToolUse", "Bash", json!({"command": DEPLOY}), &format!("c{i}"));
            event["session_id"] = json!(format!("s{i}"));
            let endpoint = h.endpoint();
            std::thread::spawn(move || crate::hook::claude_code(&endpoint, &event, now()).stdout)
        })
        .collect();
    let answers: Vec<String> = threads.into_iter().map(|t| t.join().unwrap()).collect();
    let allowed = answers.iter().filter(|a| !a.contains("operation_in_progress")).count();
    assert_eq!(allowed, 1, "{answers:#?}");
    assert_eq!(Store::new(h.state.clone()).operations().len(), 1);
    // Uploads may run side by side: they are recorded, not exclusive.
    assert!(!crate::observation::OpKind::NetworkUpload.exclusive());
}

#[test]
fn an_outcome_that_cannot_be_held_keeps_the_claim() {
    use std::os::unix::fs::PermissionsExt;
    let h = Harness::new("ledger-unwritable", &routed());
    let store = Store::new(h.state.clone());
    let (id, t) = ticket(&h, "s1", "a");
    let claimed = h.endpoint().claim(&id, now()).unwrap();
    assert_eq!(claimed.id, t.id);
    let holds = h.state.join("holds");
    std::fs::create_dir_all(&holds).unwrap();
    std::fs::set_permissions(&holds, std::fs::Permissions::from_mode(0o500)).unwrap();
    // Permissions do not bind root; nothing to show there.
    let bound = std::fs::write(holds.join("probe"), "").is_err();
    // The command ran and failed: its effects are unknown, and the hold cannot be written.
    let executed = crate::dispatch::Executed {
        outcome: Outcome::Failed { code: 1 },
        stdout: Vec::new(),
        stderr: Vec::new(),
        redacted: 0,
        hold: None,
    };
    let executed = h.endpoint().finish(&claimed, executed, now());
    std::fs::set_permissions(&holds, std::fs::Permissions::from_mode(0o700)).unwrap();
    if bound {
        assert!(executed.hold.is_none());
        assert!(String::from_utf8_lossy(&executed.stderr).contains("stays claimed"));
        assert_eq!(store.operations().len(), 1, "the unknown outcome is not dropped");
        // Storage back: the next sweep after the deadline holds it.
        assert_eq!(store.recover(now() + 3600).unwrap().len(), 1);
    } else {
        assert!(executed.hold.is_some());
    }
    assert_eq!(store.operations().len(), 0);
}

#[test]
fn a_ledger_that_cannot_be_written_fails_the_decision_closed() {
    use std::os::unix::fs::PermissionsExt;
    let h = Harness::new("ledger-storage", POLICY);
    let ledger = h.state.join("operations");
    std::fs::create_dir_all(&ledger).unwrap();
    std::fs::set_permissions(&ledger, std::fs::Permissions::from_mode(0o500)).unwrap();
    let bound = std::fs::write(ledger.join("probe"), "").is_err();
    let out = answer(&h, DEPLOY, "s1", "a", now());
    std::fs::set_permissions(&ledger, std::fs::Permissions::from_mode(0o700)).unwrap();
    if !bound {
        // As root, a directory's mode does not stop writes: the ledger could not be
        // made unwritable, and the call above claimed the change. Nothing to check.
        return;
    }
    assert_eq!(out["hookSpecificOutput"]["permissionDecision"], "deny", "{out}");
    // Writable again, the same change is allowed and claimed.
    let out = answer(&h, DEPLOY, "s1", "b", now());
    assert_eq!(
        out["hookSpecificOutput"]["permissionDecision"],
        serde_json::Value::Null,
        "{out}"
    );
    assert_eq!(Store::new(h.state.clone()).operations().len(), 1);
}

#[test]
fn a_completed_command_settles_and_a_failed_one_is_held() {
    let h = Harness::new("ledger-settle", &routed());
    let store = Store::new(h.state.clone());
    let command = "echo deployed";
    // A routed command with no consequential target claims nothing.
    let out = answer(&h, command, "s1", "a", now());
    assert!(out["hookSpecificOutput"]["updatedInput"].is_object());
    assert_eq!(store.operations().len(), 0);

    let (id, _) = ticket(&h, "s1", "b");
    let t = h.endpoint().claim(&id, now()).unwrap();
    let completed = crate::dispatch::Executed {
        outcome: Outcome::Completed { code: 0 },
        stdout: Vec::new(),
        stderr: Vec::new(),
        redacted: 0,
        hold: None,
    };
    let done = h.endpoint().finish(&t, completed.clone(), now());
    assert!(done.hold.is_none());
    assert_eq!((store.operations().len(), store.holds().len()), (0, 0));

    let (id, _) = ticket(&h, "s1", "c");
    let t = h.endpoint().claim(&id, now()).unwrap();
    let failed = crate::dispatch::Executed {
        outcome: Outcome::Failed { code: 1 },
        ..completed
    };
    let done = h.endpoint().finish(&t, failed, now());
    assert!(done.hold.is_some(), "a non-zero exit does not prove nothing changed");
    assert_eq!(store.holds().len(), 1);
}
