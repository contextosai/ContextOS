//! Unit tests of the operation ledger.

use super::*;

fn store(name: &str) -> Store {
    let dir = std::env::temp_dir().join(format!("contextos-ledger-{name}-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    Store::new(dir)
}

fn op(session: &str, call: &str, target: &str, deadline: u64) -> Operation {
    Operation {
        id: operation_id(session, call),
        session_id: session.into(),
        tool_call_id: call.into(),
        action_digest: "sha256:a".into(),
        targets: vec![target.into()],
        labels: Vec::new(),
        exclusive: vec![target.into()],
        via: Via::Hook,
        state: OperationState::Claimed,
        claimed_at: 1,
        deadline,
        lease: None,
        grant: None,
        detached: false,
        asked: false,
        silence_holds: false,
        attempt: String::new(),
        generation: 0,
        derived_id: false,
    }
}

#[test]
fn exclusive_targets_admit_one_operation_across_sessions() {
    let s = store("exclusive");
    assert!(
        s.claim_operation(&op("s1", "a", "origin/main", 100), false)
            .unwrap()
            .is_ok()
    );
    // The same operation may renew its own claim.
    assert!(
        s.claim_operation(&op("s1", "a", "origin/main", 200), false)
            .unwrap()
            .is_ok()
    );
    let other = s.claim_operation(&op("s2", "b", "origin/main", 100), false).unwrap();
    assert!(matches!(other, Err(Conflict::InFlight(o)) if o.session_id == "s1"));
    assert!(
        s.claim_operation(&op("s2", "c", "origin/dev", 100), false)
            .unwrap()
            .is_ok()
    );
    assert_eq!(s.in_flight(&operation_id("s2", "x"), "s2").unwrap().len(), 2);
}

#[test]
fn concurrent_claims_on_one_target_admit_one() {
    let s = store("race");
    let threads: Vec<_> = (0..8)
        .map(|i| {
            let s = s.clone();
            std::thread::spawn(move || {
                s.claim_operation(&op(&format!("s{i}"), "a", "prod", 100), false)
                    .unwrap()
                    .is_ok()
            })
        })
        .collect();
    let won = threads.into_iter().map(|t| t.join().unwrap()).filter(|w| *w).count();
    assert_eq!(won, 1);
}

#[test]
fn abandoned_claims_become_holds_from_any_session() {
    let s = store("recover");
    s.claim_operation(&op("s1", "a", "prod", 100), false).unwrap().unwrap();
    s.claim_operation(&op("s1", "b", "staging", 500), false)
        .unwrap()
        .unwrap();
    assert_eq!(s.recover(50).unwrap().len(), 0, "nothing past its deadline");
    let holds = s.recover(101).unwrap();
    assert_eq!(holds.len(), 1);
    assert_eq!(holds[0].targets, vec!["prod".to_string()]);
    assert_eq!(holds[0].operation.as_deref(), Some(operation_id("s1", "a").as_str()));
    assert_eq!(s.operations().len(), 1);
    // A new store over the same directory (a restart) sees the same state.
    let restarted = Store::new(s.dir.clone());
    assert_eq!(restarted.holds().len(), 1);
    assert_eq!(restarted.operations().len(), 1);
}

#[test]
fn a_hold_that_cannot_be_written_keeps_the_claim() {
    use std::os::unix::fs::PermissionsExt;
    let s = store("unwritable");
    s.claim_operation(&op("s1", "a", "prod", 100), false).unwrap().unwrap();
    std::fs::create_dir_all(s.dir.join("holds")).unwrap();
    let holds = s.dir.join("holds");
    std::fs::set_permissions(&holds, std::fs::Permissions::from_mode(0o500)).unwrap();
    // Permissions do not bind root; nothing to show there.
    let bound = std::fs::write(holds.join("probe"), "").is_err();
    let result = s.recover(101);
    std::fs::set_permissions(&holds, std::fs::Permissions::from_mode(0o700)).unwrap();
    if bound {
        assert!(result.is_err());
        assert_eq!(s.operations().len(), 1, "the claim is not dropped");
    }
    assert_eq!(s.recover(102).unwrap().len(), usize::from(bound));
    assert_eq!(s.operations().len(), 0);
}
