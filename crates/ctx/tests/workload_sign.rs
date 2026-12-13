//! A deterministic interoperability vector from Node crypto, independent of the
//! Rust signer and gateway. Only the detached proof belongs on a run request.
use serde_json::{Value, json};
use std::process::Command;

fn sign(args: &[&str]) -> (bool, Value) {
    let key = "39".repeat(32);
    let out = Command::new(env!("CARGO_BIN_EXE_ctx"))
        .args(["workload-sign", "--kid", "workload-1"])
        .args(args)
        .env("CONTEXTOS_WORKLOAD_SEED", &key)
        .output()
        .unwrap();
    for bytes in [&out.stdout, &out.stderr] {
        assert!(!String::from_utf8_lossy(bytes).contains(&key));
    }
    (
        out.status.success(),
        serde_json::from_slice(&out.stdout).unwrap_or_default(),
    )
}

#[test]
fn verifier_exports_a_detached_signature_only_for_valid_claims() {
    assert_eq!(
        sign(&["--public-key"]),
        (
            true,
            json!({"kid":"workload-1","public_key":"Lwp7KfU2UgBc1HIKP-es0IyFpOKc1vSNGQXidtrG_-8"})
        )
    );
    let claims = json!({
        "audience":"support-prod","tenant_id":"tenant_acme_prod","admitted_by":"svc_orchestrator",
        "agent_id":"agt_support","run_id":"run_measured","workload_identity":"spiffe://contextos/agents/support",
        "client_cert_sha256":format!("sha256:{}","aa".repeat(32)),
        "release":{"artifact_type":"agent_release","artifact_id":"agt_support","version":"1","sha256":format!("sha256:{}","ab".repeat(32))},
        "measured_at":"2026-12-01T10:00:00.250Z","expires_at":"2026-12-01T10:05:00.250Z"
    });
    let dir = std::env::temp_dir().join(format!("ctx-workload-sign-{}", std::process::id()));
    std::fs::create_dir(&dir).unwrap();
    let file = dir.join("claims.json");
    std::fs::write(&file, claims.to_string()).unwrap();
    let args = ["--claims", file.to_str().unwrap()];
    let expected = json!({"kid":"workload-1","measured_at":claims["measured_at"],"expires_at":claims["expires_at"],
        "signature":"3yuBXkzonQEBiRm1VbYqa2hAFWK4idZheb0AEfh3y4i5qSvjkdbV-2xR9_JwQhnV-IICMlr9riCfG5qMUrMACA"});
    assert_eq!(sign(&args), (true, expected.clone()));
    let status = dir.join("current.json");
    let previous =
        json!({"executor_generation":4,"revision":2,"statement_sha256":format!("sha256:{}","cc".repeat(32))});
    let mut prior = json!({"current":previous,"run_id":claims["run_id"],"measured_at":"2026-12-01T09:57:00Z",
        "expires_at":"2026-12-01T10:02:00Z","verified_kid":"workload-0","expired":false,"authorization_sequence":7});
    std::fs::write(&status, prior.to_string()).unwrap();
    let next = [
        "--claims",
        file.to_str().unwrap(),
        "--renew-from",
        status.to_str().unwrap(),
    ];
    let mut proof = expected;
    proof["signature"] =
        json!("NpciDKQ0ubLqFv4PVPqcbdHEBhgeqX3Xtw-Dz_zWrC_w4hpq1yKaPlzzpfmWIm5G3WVk5tjwVS4muAibYS-SBQ");
    assert_eq!(sign(&next), (true, json!({"previous":previous,"proof":proof})));
    prior["measured_at"] = claims["measured_at"].clone();
    std::fs::write(&status, prior.to_string()).unwrap();
    assert!(!sign(&next).0);
    std::fs::remove_file(status).unwrap();
    for (field, value) in [
        ("audience", json!("*")),
        ("client_cert_sha256", json!("bad")),
        ("expires_at", claims["measured_at"].clone()),
        ("release", json!({})),
        ("unknown", json!(1)),
    ] {
        let mut changed = claims.clone();
        changed[field] = value;
        std::fs::write(&file, changed.to_string()).unwrap();
        assert!(!sign(&args).0, "accepted {field}");
    }
    std::fs::remove_file(file).unwrap();
    std::fs::remove_dir(dir).unwrap();
}
