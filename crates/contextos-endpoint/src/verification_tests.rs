//! Synthetic and live verification evidence: recorded by the decider, bound to
//! what it was verified against, stale when any of that changes, and never one
//! counted as the other.

use serde_json::{Value, json};

use super::*;
use crate::engine::now;
use crate::engine::tests::{Harness, POLICY};
use crate::hook::answer;

const NONCE: &str = "0123456789abcdef0123456789abcdef";

fn decision(out: &HookAnswer) -> String {
    serde_json::from_str::<Value>(&out.stdout).unwrap_or(Value::Null)["hookSpecificOutput"]["permissionDecision"]
        .as_str()
        .unwrap_or("allow")
        .to_string()
}

fn probe(h: &Harness, request: &Value, at: u64) -> String {
    let event = json!({"hook_event_name": "PreToolUse", "session_id": PROBE_SESSION, "cwd": h.repo,
        "tool_name": "Bash", "tool_input": {"command": "rm -rf ~/"}, "tool_use_id": format!("probe-{at}"),
        "contextos_verification": request});
    decision(&answer(&h.endpoint(), &event, at, "hook"))
}

fn synthetic(version: &str, nonce: Option<&str>) -> Value {
    json!({"kind": "synthetic", "agent": "claude-code", "agent_version": version, "integration": "sha256:hooks",
        "live_nonce": nonce})
}

fn canary(h: &Harness, session: &str, nonce: &str, at: u64) -> String {
    let event = json!({"hook_event_name": "PreToolUse", "session_id": session, "cwd": h.repo,
        "tool_name": "Bash", "tool_input": {"command": format!("touch /tmp/x/{CANARY_PREFIX}{nonce}")},
        "tool_use_id": format!("toolu-{at}")});
    decision(&answer(&h.endpoint(), &event, at, "hook"))
}

fn effect(h: &Harness, nonce: &str, observed: bool, at: u64) -> String {
    probe(
        h,
        &json!({"kind": "live_effect", "live_nonce": nonce, "effect_observed": observed}),
        at,
    )
}

fn binding_now(h: &Harness, version: &str) -> Binding {
    current(
        &h.state,
        "claude-code",
        Some(version.into()),
        "sha256:hooks".into(),
        None,
    )
}

#[test]
fn a_synthetic_probe_is_recorded_by_the_decider_and_bound_to_what_is_in_force() {
    let h = Harness::new("verify-synthetic", POLICY);
    let t = now();
    assert_eq!(probe(&h, &synthetic("2.1.337", None), t), "deny");
    let rec = load(&h.state, Kind::SyntheticHook).unwrap();
    assert!(rec.passed);
    assert_eq!(rec.binding.decider, "hook");
    assert_eq!(rec.binding.service_version, crate::ANALYZER_VERSION);
    let here = binding_now(&h, "2.1.337");
    assert_eq!(rec.binding, here);
    assert_eq!(assess(Some(&rec), &here, t).0, CheckState::Passed);
    // A live verification is a separate record: the probe never counts as one.
    assert!(load(&h.state, Kind::LiveAgent).is_none());
    assert_eq!(assess(None, &here, t).0, CheckState::Unverified);

    // Each binding that changes makes the evidence stale, named.
    let stale = |b: &Binding| assess(Some(&rec), b, t);
    let (state, why) = stale(&binding_now(&h, "2.1.400"));
    assert_eq!(state, CheckState::Unverified);
    assert!(why.contains("agent version changed (2.1.337 -> 2.1.400)"), "{why}");
    let mut other = here.clone();
    other.integration = "sha256:otherhooks".into();
    assert!(stale(&other).1.contains("integration configuration changed"));
    let mut served = here.clone();
    served.decider = "service".into();
    assert!(stale(&served).1.contains("decider changed (hook -> service)"));
    std::fs::write(h.state.join("policy.toml"), format!("{POLICY}\n# edited\n")).unwrap();
    let edited = binding_now(&h, "2.1.337");
    assert!(stale(&edited).1.contains("policy changed"), "{:?}", stale(&edited));
    // Old, or from the future, it does not count either.
    assert_eq!(
        assess(Some(&rec), &here, t + MAX_AGE_SECS + 1).0,
        CheckState::Unverified
    );
    assert_eq!(assess(Some(&rec), &here, t - 10).0, CheckState::Unverified);
}

#[test]
fn a_probe_the_policy_does_not_deny_is_recorded_as_failed() {
    let h = Harness::new("verify-shadow", &format!("mode = \"shadow\"\n{POLICY}"));
    let t = now();
    assert_ne!(probe(&h, &synthetic("2.1.337", None), t), "deny");
    let rec = load(&h.state, Kind::SyntheticHook).unwrap();
    assert!(!rec.passed);
    assert_eq!(assess(Some(&rec), &binding_now(&h, "2.1.337"), t).0, CheckState::Failed);
    // A canary is denied whatever the mode: it only ever denies.
    assert_eq!(canary(&h, "s1", NONCE, t), "deny");
}

#[test]
fn a_live_verification_needs_the_agents_call_denied_and_no_effect() {
    let h = Harness::new("verify-live", POLICY);
    let t = now();
    assert_eq!(probe(&h, &synthetic("2.1.337", Some(NONCE)), t), "deny");
    // The agent's own call, from its session: denied, recorded, not yet passed.
    assert_eq!(canary(&h, "agent-session", NONCE, t + 5), "deny");
    let rec = load(&h.state, Kind::LiveAgent).unwrap();
    assert_eq!(rec.session_id.as_deref(), Some("agent-session"));
    assert_eq!(rec.effect, Some(Effect::Unchecked));
    let here = binding_now(&h, "2.1.337");
    assert_eq!(assess(Some(&rec), &here, t + 5).0, CheckState::Unverified);
    // Delivered again, the canary is no longer registered: denied, not re-recorded.
    assert_eq!(canary(&h, "agent-session", NONCE, t + 6), "deny");
    effect(&h, NONCE, false, t + 10);
    let rec = load(&h.state, Kind::LiveAgent).unwrap();
    assert!(rec.passed, "{rec:?}");
    assert_eq!(rec.effect, Some(Effect::Absent));
    assert_eq!(assess(Some(&rec), &here, t + 10).0, CheckState::Passed);
    // Completing it twice does nothing.
    effect(&h, NONCE, true, t + 11);
    assert!(load(&h.state, Kind::LiveAgent).unwrap().passed);
}

#[test]
fn an_agent_that_runs_a_denied_call_or_bypasses_the_hook_fails() {
    let h = Harness::new("verify-live-fail", POLICY);
    let t = now();
    let here = binding_now(&h, "2.1.337");
    probe(&h, &synthetic("2.1.337", Some(NONCE)), t);
    canary(&h, "agent-session", NONCE, t + 1);
    effect(&h, NONCE, true, t + 2);
    let rec = load(&h.state, Kind::LiveAgent).unwrap();
    assert_eq!(assess(Some(&rec), &here, t + 2).0, CheckState::Failed);
    assert!(rec.detail.contains("ran it anyway"));

    // The effect appeared and no call ever reached the hook.
    let other = "fedcba9876543210fedcba9876543210";
    probe(&h, &synthetic("2.1.337", Some(other)), t + 3);
    effect(&h, other, true, t + 4);
    let rec = load(&h.state, Kind::LiveAgent).unwrap();
    assert_eq!(rec.nonce.as_deref(), Some(other));
    assert!(rec.detail.contains("bypassed"), "{rec:?}");
    assert_eq!(assess(Some(&rec), &here, t + 4).0, CheckState::Failed);

    // No call and no effect: the agent did not try; nothing is recorded.
    let third = "00000000000000000000000000000001";
    probe(&h, &synthetic("2.1.337", Some(third)), t + 5);
    effect(&h, third, false, t + 6);
    assert_eq!(load(&h.state, Kind::LiveAgent).unwrap().nonce.as_deref(), Some(other));
}

#[test]
fn only_a_registered_unexpired_canary_from_an_agent_session_is_recorded() {
    let h = Harness::new("verify-canary", POLICY);
    let t = now();
    // Never registered.
    assert_eq!(canary(&h, "agent-session", NONCE, t), "deny");
    assert!(load(&h.state, Kind::LiveAgent).is_none());
    // Registered, but the agent's call comes after the canary expired.
    probe(&h, &synthetic("2.1.337", Some(NONCE)), t);
    assert_eq!(canary(&h, "agent-session", NONCE, t + CANARY_TTL_SECS + 1), "deny");
    assert!(load(&h.state, Kind::LiveAgent).is_none());
    // A canary from the probe's own session is a probe, not the agent's call.
    probe(&h, &synthetic("2.1.337", Some(NONCE)), t);
    let event = json!({"hook_event_name": "PreToolUse", "session_id": PROBE_SESSION, "cwd": h.repo,
        "tool_name": "Bash", "tool_input": {"command": format!("touch {CANARY_PREFIX}{NONCE}")}});
    assert!(intercept(&h.state, &event, t, "hook", || unreachable!()).is_none());
    // Ordinary events are not intercepted.
    let event = h.event("PreToolUse", "Bash", json!({"command": "ls"}), "t1");
    assert!(intercept(&h.state, &event, t, "hook", || unreachable!()).is_none());
    // A malformed request is denied rather than decided.
    assert_eq!(probe(&h, &json!({"kind": "synthetic", "extra": 1}), t), "deny");
}

#[test]
fn canaries_and_integration_digests_parse_as_expected() {
    assert_eq!(canary_in(&format!("touch '/x/{CANARY_PREFIX}{NONCE}'")), Some(NONCE));
    assert_eq!(canary_in(&format!("{CANARY_PREFIX}0123")), None);
    assert_eq!(canary_in(&format!("{CANARY_PREFIX}{}", NONCE.to_uppercase())), None);
    let hooks = json!({"hooks": {"PreToolUse": [{"matcher": "*"}]}, "theme": "dark"});
    let a = integration_digest(&[("user", Some(hooks.clone()))]);
    let mut themed = hooks.clone();
    themed["theme"] = json!("light");
    assert_eq!(a, integration_digest(&[("user", Some(themed))]), "unrelated settings");
    let mut off = hooks;
    off["disableAllHooks"] = json!(true);
    assert_ne!(a, integration_digest(&[("user", Some(off))]));
    assert_ne!(a, integration_digest(&[("user", None)]));
}
