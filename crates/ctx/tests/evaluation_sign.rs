//! Lock the wire format against a fixed Ed25519 vector independently verified
//! with Node's crypto module. A changed timestamp, identity or domain must differ.
use std::process::Command;

use serde_json::{Value, json};

fn ctx(args: &[&str]) -> (bool, Value) {
    let test_seed = "11".repeat(32);
    let output = Command::new(env!("CARGO_BIN_EXE_ctx"))
        .args(["evaluation-sign", "--kid", "quality-1"])
        .args(args)
        .env("CONTEXTOS_EVALUATION_SEED", &test_seed)
        .output()
        .unwrap();
    for bytes in [&output.stdout, &output.stderr] {
        assert!(!String::from_utf8_lossy(bytes).contains(&test_seed));
    }
    (
        output.status.success(),
        serde_json::from_slice(&output.stdout).unwrap_or(Value::Null),
    )
}

#[test]
fn sign_and_export_are_interoperable_and_reject_ambiguous_input() {
    let public = ctx(&["--public-key"]);
    assert_eq!(
        public,
        (
            true,
            json!({"kid":"quality-1","public_key":"0EqyMnQrtKs6E2i9RhXk5tAiSrcaAWuvhSCjMsl3hzc"})
        )
    );
    let mut report = json!({
        "release":{"artifact_type":"agent_release","artifact_id":"agt_support","version":"2026.11.2",
            "sha256":format!("sha256:{}", "ab".repeat(32))},
        "suite_id":"refund_regression","suite_version":"3","outcome":"passed",
        "cases_passed":40,"cases_total":40,"report_ref":"evals://refund_regression/3/run-881"
    });
    let dir = std::env::temp_dir().join(format!("ctx-evaluation-sign-{}", std::process::id()));
    std::fs::create_dir(&dir).unwrap();
    let file = dir.join("result.json");
    std::fs::write(&file, report.to_string()).unwrap();
    let path = file.to_str().unwrap();
    let at = "2026-10-02T02:03:04.987Z";
    let args = [
        "--result",
        path,
        "--tenant-id",
        "tenant_acme_prod",
        "--evaluator",
        "svc_quality_judge",
        "--completed-at",
        at,
    ];
    let (ok, signed) = ctx(&args);
    assert!(ok);
    report["attestation"] = json!({"kid":"quality-1","completed_at":at,
        "signature":"X3-C9CnqzM6OZiUH4dNx-rwgIcyTjNjOVYvqVYk8gcEegepEAsSoTzp30WtJjEg2VvRDX4Gs7idaP5i8Q0T8BA"});
    assert_eq!(signed, report);
    assert!(!ctx(&args[..6]).0);
    std::fs::write(&file, signed.to_string()).unwrap();
    assert!(!ctx(&args).0, "an already signed report is not unsigned input");
    std::fs::write(&file, r#"{"outcome":"failed","outcome":"passed"}"#).unwrap();
    assert!(!ctx(&args).0);
    std::fs::remove_file(&file).unwrap();
    std::fs::remove_dir(&dir).unwrap();
}
