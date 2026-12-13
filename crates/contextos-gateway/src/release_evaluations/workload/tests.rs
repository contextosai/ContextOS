use super::*;
use contextos_audit::pack_signature::public_key;
use serde_json::json;

const SEED: [u8; 32] = [61; 32];
const NOW: &str = "2026-12-12T10:00:00.123Z";
const END: &str = "2026-12-12T10:01:00.123Z";

fn rules() -> Value {
    json!({"rules":[{"agents":["*"],"suites":["safety"],"suite_versions":{"safety":"v3"}}],
        "workload":{"audience":"prod","max_age_seconds":60,
        "verifiers":[{"tenant_id":"tenant","kid":"key","public_key":public_key(&SEED)}]}})
}

fn policy(v: Value) -> ReleaseEvaluationPolicy {
    serde_json::from_value(v).unwrap()
}

#[test]
fn trust_needs_full_coverage_bounded_age_and_dedicated_keys() {
    policy(rules()).validate().unwrap();
    for (field, value) in [
        ("/rules/0/agents", json!(["agent"])),
        ("/workload/audience", json!("*")),
        ("/workload/max_age_seconds", json!(0)),
        ("/workload/max_age_seconds", json!(86401)),
        ("/workload/verifiers/0/tenant_id", json!("*")),
        ("/workload/verifiers/0/kid", json!("  ")),
        ("/workload/verifiers/0/public_key", json!("invalid")),
        ("/workload/verifiers", json!([])),
    ] {
        let mut r = rules();
        *r.pointer_mut(field).unwrap() = value;
        assert!(policy(r).validate().is_err(), "{field}");
    }
    let mut r = rules();
    r["signers"] = json!([{"tenant_id":"tenant","evaluator":"quality","kid":"eval","suite_id":"safety","public_key":public_key(&SEED)}]);
    assert!(policy(r.clone()).validate().is_err());
    r["signers"][0]["public_key"] = json!(public_key(&[55; 32]));
    policy(r).validate().unwrap();
    let mut r = rules();
    let second = r["workload"]["verifiers"][0].clone();
    r["workload"]["verifiers"].as_array_mut().unwrap().push(second);
    assert!(policy(r.clone()).validate().is_err());
    r["workload"]["verifiers"][1]["public_key"] = json!(public_key(&[55; 32]));
    assert!(policy(r.clone()).validate().is_err());
    r["workload"]["verifiers"][1]["kid"] = json!("next");
    policy(r).validate().unwrap();
}

#[test]
fn quarantine_requires_named_reviewers_for_an_attested_tenant() {
    let mut r = rules();
    for invalid in [
        json!({"tenant":[]}),
        json!({"unknown":["operator"]}),
        json!({"tenant":["*"]}),
        json!({"tenant":["  "]}),
    ] {
        r["workload"]["quarantine_reviewers"] = invalid;
        assert!(policy(r.clone()).validate().is_err());
    }
    r["workload"]["quarantine_reviewers"] = json!({"tenant":["operator"]});
    policy(r).validate().unwrap();
}

#[test]
fn tower_recovery_requires_one_controller_and_separate_pinned_keys() {
    let mut r = rules();
    let key = public_key(&[19; 32]);
    r["workload"]["tower_recovery"] = json!({"tenant":{"source":"eu","max_age_seconds":60,"keys":{"journal":key}}});
    assert!(policy(r.clone()).validate().is_err());
    r["workload"]["quarantine_reviewers"] = json!({"tenant":["ops","other"]});
    assert!(policy(r.clone()).validate().is_err());
    r["workload"]["quarantine_reviewers"] = json!({"tenant":["ops"]});
    let valid = policy(r.clone());
    valid.validate().unwrap();
    let mut audit = contextos_audit::KeyRing::new();
    audit.insert_retired(
        "former",
        contextos_audit::pack_signature::decode_public_key(&key).unwrap(),
        NOW,
    );
    assert!(valid.workload.unwrap().check_audit_keys(&audit).is_err());
    for (field, value) in [
        ("source", json!("*")),
        ("max_age_seconds", json!(0)),
        ("max_age_seconds", json!(301)),
        ("keys", json!({})),
        ("keys", json!({"*":key})),
        ("keys", json!({"bad":"oops"})),
        ("keys", json!({"same":public_key(&SEED)})),
        ("keys", json!({"old":key,"next":key})),
    ] {
        let mut invalid = r.clone();
        invalid["workload"]["tower_recovery"]["tenant"][field] = value;
        assert!(policy(invalid).validate().is_err(), "{field}");
    }
    r["workload"]["tower_recovery"]["tenant"]["keys"]["next"] = json!(public_key(&[20; 32]));
    policy(r).validate().unwrap();
}

fn claims() -> Claims {
    Claims {
        audience: "prod".into(),
        tenant_id: "tenant".into(),
        agent_id: "agent".into(),
        run_id: "run".into(),
        admitted_by: "caller".into(),
        workload_identity: "worker".into(),
        client_cert_sha256: format!("sha256:{}", "aa".repeat(32)),
        release: json!({"artifact_id":"agent","artifact_type":"agent_release","version":"1","sha256":format!("sha256:{}","bb".repeat(32))}),
        measured_at: NOW.into(),
        expires_at: "2026-12-12T10:05:00Z".into(),
    }
}

fn binding(c: &Claims) -> WorkloadBinding {
    WorkloadBinding {
        client_cert_sha256: c.client_cert_sha256.clone(),
        workload_identity: c.workload_identity.clone(),
        renewal: None,
        quarantine: None,
        proof: workload_signature::sign(&SEED, "key", c).unwrap(),
    }
}

fn check(at: &str, b: Option<&WorkloadBinding>) -> ReleaseGate {
    let mut gate = ReleaseGate::decide(&[], "tenant", "agent", "caller", &[claims().release], &[], at.into());
    gate.verify_workload(policy(rules()).workload.as_ref(), "tenant", "caller", "run", b);
    gate
}

#[test]
fn both_expiry_bounds_are_exclusive_and_future_measurements_cannot_pass() {
    let mut c = claims();
    let b = binding(&c);
    assert_eq!(check(NOW, Some(&b)).reason, None);
    assert_eq!(
        check("2026-12-12T10:00:00.122999Z", Some(&b)).reason,
        Some("workload_time_invalid")
    );
    assert_eq!(check("2026-12-12T10:01:00.122999Z", Some(&b)).reason, None);
    assert_eq!(check(END, Some(&b)).reason, Some("workload_attestation_expired"));
    c.expires_at = "2026-12-12T10:00:10.123Z".into();
    assert_eq!(
        check(&c.expires_at, Some(&binding(&c))).reason,
        Some("workload_attestation_expired")
    );
    c.expires_at = NOW.into();
    assert_eq!(check(NOW, Some(&binding(&c))).reason, Some("workload_time_invalid"));
    assert_eq!(check(NOW, None).reason, Some("workload_attestation_required"));
}

#[test]
fn a_signature_cannot_be_transferred_or_retimed() {
    for field in [
        "audience",
        "tenant_id",
        "run_id",
        "agent_id",
        "admitted_by",
        "workload_identity",
        "client_cert_sha256",
        "release",
        "measured_at",
        "expires_at",
    ] {
        let mut other = json!(claims());
        other[field] = json!("changed");
        let altered: Claims = serde_json::from_value(other).unwrap();
        let mut b = binding(&claims());
        b.proof = binding(&altered).proof;
        // Time fields travel with the proof, so restore the original timestamps.
        b.proof.measured_at = claims().measured_at;
        b.proof.expires_at = claims().expires_at;
        let gate = check(NOW, Some(&b));
        assert_eq!(gate.reason, Some("workload_signature_invalid"), "{field}");
        assert!(gate.workload.is_none());
    }
}
