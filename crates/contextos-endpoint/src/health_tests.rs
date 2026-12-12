//! The continuous health checks: abandoned claims are held before their deadline,
//! fencing problems are named, holds, policy freshness, state integrity and
//! connectivity are reported, and nothing unchecked reads as ok.

use serde_json::json;

use super::*;
use crate::ledger::{Operation, OperationState, Via};
use crate::store::{Hold, Store};

fn store(name: &str) -> Store {
    let dir = std::env::temp_dir().join(format!("contextos-health-{name}-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    Store::new(dir)
}

fn dispatched(id: &str, lease: Option<u32>, claimed_at: u64) -> Operation {
    Operation {
        id: id.into(),
        session_id: "s1".into(),
        tool_call_id: id.into(),
        action_digest: format!("sha256:{id}"),
        targets: vec![format!("k8s://{id}")],
        labels: Vec::new(),
        exclusive: Vec::new(),
        via: Via::Executor,
        state: OperationState::Dispatching,
        claimed_at,
        deadline: claimed_at + 3600,
        lease,
        grant: None,
        detached: false,
        asked: false,
        silence_holds: false,
        attempt: String::new(),
        generation: 0,
        derived_id: false,
    }
}

fn level(checks: &[Check], name: &str) -> Level {
    checks.iter().find(|c| c.name == name).unwrap().level
}

/// A process id that existed and is gone.
fn dead_pid() -> u32 {
    let mut child = std::process::Command::new("true").spawn().unwrap();
    let pid = child.id();
    child.wait().unwrap();
    pid
}

#[test]
fn processes_are_alive_until_they_are_gone() {
    assert!(process_alive(std::process::id()));
    // Another user's process (init, or launchd) exists all the same.
    assert!(process_alive(1));
    assert!(!process_alive(0));
    assert!(!process_alive(dead_pid()));
}

#[test]
fn a_claim_whose_executor_is_gone_is_held_before_its_deadline() {
    let s = store("abandoned");
    let now = 10_000;
    let gone = dead_pid();
    for op in [
        dispatched("op-gone", Some(gone), now - 120),
        dispatched("op-running", Some(std::process::id()), now - 120),
        dispatched("op-starting", Some(gone), now - 10),
    ] {
        s.claim_operation(&op, false).unwrap().unwrap();
    }
    let mut hooked = dispatched("op-hook", None, now - 120);
    hooked.via = Via::Hook;
    hooked.state = OperationState::Claimed;
    s.claim_operation(&hooked, false).unwrap().unwrap();

    let held = recover(&s, now, &lease_held).unwrap();
    assert_eq!(held, 1);
    let holds = s.holds();
    assert_eq!(holds.len(), 1);
    assert_eq!(holds[0].operation.as_deref(), Some("op-gone"));
    assert!(holds[0].reason.contains("no longer holds it"), "{}", holds[0].reason);
    // Running, starting (within the grace) and the hook's claim stay claimed.
    let left: Vec<String> = s.operations().into_iter().map(|o| o.id).collect();
    assert_eq!(left.len(), 3, "{left:?}");
    let checks = ledger(&s, now, &lease_held);
    assert_eq!(level(&checks, "abandoned_claims"), Level::Ok);
    assert_eq!(level(&checks, "leases_and_fencing"), Level::Ok);
    // The deadline still applies to all of them.
    recover(&s, now + 7200, &lease_held).unwrap();
    assert_eq!(s.operations().len(), 0);
}

#[test]
fn fencing_problems_and_unheld_overdue_claims_are_named() {
    let s = store("fencing");
    let now = 10_000;
    let mut unleased = dispatched("op-unleased", None, now - 5);
    unleased.attempt = "a1".into();
    s.record_operation(&unleased).unwrap();
    let checks = ledger(&s, now, &lease_held);
    let fencing = checks.iter().find(|c| c.name == "leases_and_fencing").unwrap();
    assert_eq!(fencing.level, Level::Failed);
    assert!(fencing.detail.contains("without a lease"), "{}", fencing.detail);

    let s = store("fencing-backwards");
    let mut backwards = dispatched("op-backwards", Some(std::process::id()), now);
    backwards.deadline = now - 1;
    s.record_operation(&backwards).unwrap();
    let checks = ledger(&s, now, &lease_held);
    assert_eq!(level(&checks, "leases_and_fencing"), Level::Failed);
    // Past its deadline and not held (no sweep ran): reported as such.
    assert_eq!(level(&checks, "abandoned_claims"), Level::Failed);

    // Held, but the claim was not removed yet (a crash between the two writes).
    let s = store("fencing-settling");
    let op = dispatched("op-held", Some(std::process::id()), now - 5);
    s.record_operation(&op).unwrap();
    s.hold(&Hold {
        id: "hold_held".into(),
        session_id: "s1".into(),
        action_digest: op.action_digest.clone(),
        targets: op.targets.clone(),
        reason: "no outcome reported".into(),
        at: now,
        operation: Some(op.id.clone()),
    })
    .unwrap();
    let checks = ledger(&s, now, &lease_held);
    assert_eq!(level(&checks, "leases_and_fencing"), Level::Warning);
    assert_eq!(level(&checks, "abandoned_claims"), Level::Ok);
}

#[test]
fn holds_and_policy_freshness_are_reported() {
    let s = store("holds");
    let now = 200_000;
    assert_eq!(holds(&s, now).level, Level::Ok);
    for (id, at) in [("h1", now - 100), ("h2", now - OLD_HOLD_SECS - 1)] {
        s.hold(&Hold {
            id: id.into(),
            session_id: "s1".into(),
            action_digest: "sha256:a".into(),
            targets: Vec::new(),
            reason: "no outcome reported".into(),
            at,
            operation: None,
        })
        .unwrap();
    }
    let found = holds(&s, now);
    assert_eq!(found.level, Level::Warning);
    assert!(found.detail.starts_with("2 awaiting"), "{}", found.detail);
    assert!(found.detail.contains("1 older than a day"));

    let signed = |valid_until, suspended| PolicySource::Signed {
        bundle_digest: "sha256:b".into(),
        issuer: "acme".into(),
        kid: "k1".into(),
        valid_until,
        offline_verdict: crate::policy::Verdict::Deny,
        suspended,
    };
    let fresh = |source: &PolicySource, current| policy_freshness(source, current, now).level;
    assert_eq!(fresh(&signed(now + 3 * 86_400, false), None), Level::Ok);
    assert_eq!(fresh(&signed(now + 3600, false), None), Level::Warning);
    assert_eq!(fresh(&signed(now - 1, false), None), Level::Failed);
    assert_eq!(fresh(&signed(now + 3 * 86_400, true), None), Level::Failed);
    assert_eq!(fresh(&signed(now + 3 * 86_400, false), Some(false)), Level::Warning);
    let local = PolicySource::Local {
        path: "policy.toml".into(),
    };
    assert_eq!(fresh(&local, Some(true)), Level::NotApplicable);
    let invalid = PolicySource::Invalid {
        reason: "bad signature".into(),
    };
    assert_eq!(fresh(&invalid, None), Level::Failed);
}

#[test]
fn integrity_finds_a_truncated_journal_and_an_unreadable_trusted_file() {
    let s = store("integrity");
    for i in 0..3 {
        s.with_session("sess-1", 10 + i, |state, journal| {
            state.decisions += 1;
            journal.record(json!({"kind": "decision", "i": i}));
        })
        .unwrap();
    }
    let found = integrity(&s.dir);
    assert_eq!(found.level, Level::Ok, "{}", found.detail);
    assert!(found.detail.contains("1 journals verified"));

    let path = s.session_dir("sess-1").join("journal.jsonl");
    let text = std::fs::read_to_string(&path).unwrap();
    let truncated: Vec<&str> = text.lines().take(2).collect();
    std::fs::write(&path, truncated.join("\n") + "\n").unwrap();
    let found = integrity(&s.dir);
    assert_eq!(found.level, Level::Failed);
    assert!(found.detail.contains("does not match its state"), "{}", found.detail);

    std::fs::write(&path, &text).unwrap();
    assert_eq!(integrity(&s.dir).level, Level::Ok);
    std::fs::write(s.dir.join("trust.json"), "{").unwrap();
    let found = integrity(&s.dir);
    assert_eq!(found.level, Level::Failed);
    assert!(found.detail.contains("trust.json"));
}

#[test]
fn connectivity_follows_the_last_report_of_an_enrolled_device() {
    let s = store("connectivity");
    let now = 500_000;
    assert_eq!(connectivity(&s.dir, now).level, Level::NotApplicable);
    crate::fleet::save_device(
        &s.dir,
        &crate::fleet::Device {
            device_id: "dev_1".into(),
            tower: "https://tower.example.com".into(),
            key: "00".repeat(32),
            sequence: 0,
        },
    )
    .unwrap();
    assert_eq!(connectivity(&s.dir, now).level, Level::Warning);
    record_report(&s.dir, now, Ok(())).unwrap();
    assert_eq!(connectivity(&s.dir, now + 60).level, Level::Ok);
    assert_eq!(connectivity(&s.dir, now + REPORT_STALE_SECS + 1).level, Level::Warning);
    record_report(&s.dir, now + 3600, Err("connection refused".into())).unwrap();
    let found = connectivity(&s.dir, now + 3600);
    assert_eq!(found.level, Level::Warning);
    assert!(
        found.detail.contains("connection refused") && found.detail.contains("1h ago"),
        "{}",
        found.detail
    );
}

#[test]
fn checks_add_up_and_nothing_unchecked_is_ok() {
    assert_eq!(recovery(None, 60, None, 100).level, Level::Unverified);
    assert_eq!(recovery(Some(90), 60, None, 100).level, Level::Ok);
    assert_eq!(recovery(Some(90), 60, Some("read-only"), 100).level, Level::Failed);
    assert_eq!(recovery(Some(0), 60, None, 1000).level, Level::Failed, "overdue");
    let health = Health::of(
        1,
        vec![
            check("a", Level::Ok, ""),
            check("b", Level::Warning, ""),
            check("c", Level::Unverified, ""),
        ],
    );
    assert!(health.healthy);
    assert_eq!(health.warnings, ["b"]);
    assert_eq!(health.unverified, ["c"]);
    let health = health.with(check("a", Level::Failed, "replaced"));
    assert!(!health.healthy);
    assert_eq!(health.failed, ["a"]);
    assert_eq!(health.checks.len(), 3);
}
