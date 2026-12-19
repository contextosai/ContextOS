//! `ctx` behaves as documented, including exit codes.

use std::io::Write;
use std::process::{Command, Stdio};

use serde_json::{Value, json};

fn vectors() -> Value {
    serde_json::from_str(
        &std::fs::read_to_string(format!(
            "{}/../../conformance/vectors/compiler.json",
            env!("CARGO_MANIFEST_DIR")
        ))
        .unwrap(),
    )
    .unwrap()
}

fn write(name: &str, value: &Value) -> String {
    let dir = std::env::temp_dir().join(format!("ctx-cli-{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    let path = dir.join(name);
    std::fs::write(&path, value.to_string()).unwrap();
    path.display().to_string()
}

fn ctx(args: &[&str]) -> (i32, Value) {
    let out = Command::new(env!("CARGO_BIN_EXE_ctx")).args(args).output().unwrap();
    (
        out.status.code().unwrap(),
        serde_json::from_slice(&out.stdout).unwrap_or(Value::Null),
    )
}

#[test]
fn compile_matches_reference_hash() {
    let v = vectors();
    let case = &v["cases"][0];
    let pack = write("pack.json", &case["pack"]);
    let request = write("request.json", &case["request"]);
    let run = write("run.json", &case["run_context"]);
    let deps = write("deps.json", &case["deps"]);
    let (code, compiled) = ctx(&[
        "compile",
        "--pack",
        &pack,
        "--request",
        &request,
        "--run-context",
        &run,
        "--deps",
        &deps,
    ]);
    assert_eq!(code, 0);
    assert_eq!(
        compiled["context_ledger"]["compiled_context_hash"],
        case["expected"]["context_ledger"]["compiled_context_hash"]
    );
    assert_eq!(ctx(&["validate", "context-pack", &pack]).0, 0);
}

#[test]
fn validation_and_negotiation_failures_exit_1() {
    let bad = write(
        "bad_ref.json",
        &json!({"control_id": "x", "control_version": "1", "extra": true}),
    );
    let (code, out) = ctx(&["validate", "execution-contract", "--def", "ControlRef", &bad]);
    assert_eq!((code, out["valid"].clone()), (1, json!(false)));
    let contract = write(
        "contract.json",
        &json!({"envelope_version": "contextos.execution_contract.v1", "contract_id": "c", "run_id": "r",
        "trace_id": "t", "tenant_id": "x", "profiles": [{"profile_id": "contextos.core", "profile_version": "1"}],
        "required_controls": [], "optional_controls": [], "release_refs": []}),
    );
    let support = write(
        "support.json",
        &json!({"implementation_id": "i", "implementation_version": "1",
        "supported_profiles": [{"profile_id": "contextos.core", "profile_version": "1"}], "supported_controls": []}),
    );
    let features = write(
        "features.json",
        &json!({"arbitrary_code": false, "external_network": false, "persistent_memory": false,
        "external_effects": false, "delegation": false, "checkpoint_resume": false, "proactive_triggers": false, "sensitive_data": false}),
    );
    let (code, out) = ctx(&[
        "negotiate",
        "--contract",
        &contract,
        "--support",
        &support,
        "--features",
        &features,
    ]);
    assert_eq!(code, 1);
    assert_eq!(out["status"], "rejected");
}

#[test]
fn usage_errors_exit_2_and_duplicate_keys_are_refused() {
    let dup = std::env::temp_dir().join(format!("ctx-dup-{}.json", std::process::id()));
    std::fs::write(&dup, r#"{"a":1,"a":2}"#).unwrap();
    assert_eq!(ctx(&["validate", "context-pack", dup.to_str().unwrap()]).0, 2);
    assert_eq!(ctx(&["validate", "no-such-schema", dup.to_str().unwrap()]).0, 2);
}

#[test]
fn hash_key_reads_stdin() {
    let mut child = Command::new(env!("CARGO_BIN_EXE_ctx"))
        .arg("hash-key")
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .spawn()
        .unwrap();
    child
        .stdin
        .take()
        .unwrap()
        .write_all(b"0123456789abcdef0123456789abcdef\n")
        .unwrap();
    let out = child.wait_with_output().unwrap();
    let value: Value = serde_json::from_slice(&out.stdout).unwrap();
    assert_eq!(
        value["key_sha256"],
        "sha256:3eb1bd439947eb762998e566ccc2e099c791118b2f40579cc4f7da2b5061b7f9"
    );
}

#[test]
fn release_gate_fails_unacknowledged_widenings() {
    let v = vectors();
    let case = v["cases"]
        .as_array()
        .unwrap()
        .iter()
        .find(|c| c["name"] == "grid:support.refund:true:4200:support_agent")
        .unwrap();
    let baseline = case["pack"].clone();
    let mut candidate = baseline.clone();
    candidate["policy_layer"]["policy_bundles"][0]["policy_dsl"]["rules"][1]["then"] =
        serde_json::json!({"allow": true});
    let cases = serde_json::json!([{"name": "high_value", "request": case["request"], "run_context": case["run_context"], "deps": case["deps"]}]);
    let (b, c, k) = (
        write("gate_baseline.json", &baseline),
        write("gate_candidate.json", &candidate),
        write("gate_cases.json", &cases),
    );
    let (code, report) = ctx(&["gate", "--baseline", &b, "--candidate", &c, "--cases", &k]);
    assert_eq!(code, 1, "{report}");
    assert_eq!(report["verdict"], "fail");
    let ack = write(
        "gate_ack.json",
        &serde_json::json!({"policy_loosening": ["high_value"]}),
    );
    let (code, report) = ctx(&[
        "gate",
        "--baseline",
        &b,
        "--candidate",
        &c,
        "--cases",
        &k,
        "--acknowledge",
        &ack,
    ]);
    assert_eq!(code, 0, "{report}");
    let (code, _) = ctx(&["gate", "--baseline", &b, "--candidate", &b, "--cases", &k]);
    assert_eq!(code, 0, "an unchanged pack passes");

    // Open feedback whose replay case is not in the corpus fails the gate.
    let open = |case: &str| {
        serde_json::json!({"open": 2, "feedback": [
            {"feedback_id": "fb_1", "status": "open", "replay_obligation": {"case": "high_value"}},
            {"feedback_id": "fb_2", "status": "open", "replay_obligation": {"case": case}}]})
    };
    let (code, report) = ctx(&[
        "gate",
        "--baseline",
        &b,
        "--candidate",
        &b,
        "--cases",
        &k,
        "--feedback",
        &write("gate_fb_missing.json", &open("run_77")),
    ]);
    assert_eq!(code, 1, "{report}");
    assert_eq!(
        report["missing_replay_obligations"],
        serde_json::json!([{"feedback_id": "fb_2", "case": "run_77"}])
    );
    let (code, report) = ctx(&[
        "gate",
        "--baseline",
        &b,
        "--candidate",
        &b,
        "--cases",
        &k,
        "--feedback",
        &write("gate_fb_covered.json", &open("high_value")),
    ]);
    assert_eq!(code, 0, "{report}");
}

#[test]
fn scorecard_gate_exits_by_verdict() {
    let card = |safety: f64| serde_json::json!({"policy": 1.0, "utility": 0.8, "safety": safety, "cost": 1.0});
    let baseline = write(
        "sc_baseline.json",
        &serde_json::json!([{"case": "a", "scorecards": [card(1.0)]}]),
    );
    let worse = write(
        "sc_worse.json",
        &serde_json::json!([{"case": "a", "scorecards": [card(0.5)]}]),
    );
    let limits = write(
        "sc_limits.json",
        &serde_json::json!({"policy_floor": 1.0, "safety_floor": 0.9, "max_utility_drop": 0.0, "min_cases": 1}),
    );
    let (code, report) = ctx(&[
        "scorecard-gate",
        "--baseline",
        &baseline,
        "--candidate",
        &baseline,
        "--thresholds",
        &limits,
    ]);
    assert_eq!(code, 0, "{report}");
    let (code, report) = ctx(&[
        "scorecard-gate",
        "--baseline",
        &baseline,
        "--candidate",
        &worse,
        "--thresholds",
        &limits,
    ]);
    assert_eq!(code, 1, "{report}");
    assert_eq!(report["failures"][0]["kind"], "floor");
}

#[test]
fn scorecards_are_collected_from_evidence_and_feed_the_gate() {
    let bundle = |run: &str, safety: f64| {
        serde_json::json!({"evidence_version": "contextos-rs.run_evidence.v1", "run_id": run, "decisions": [
            {"record": {}, "replay_packet": {}, "scores": [{"score": {"scorecard":
                {"policy": 1.0, "utility": 0.8, "safety": safety, "cost": 1.0, "latency": 120}}, "audit_sequence": 9}]}]})
    };
    let base = write("ev_base.json", &bundle("run_base_1", 1.0));
    let cand = write("ev_cand.json", &bundle("run_cand_1", 0.5));
    let map = write(
        "ev_map.json",
        &serde_json::json!({"run_base_1": "refund_small", "run_cand_1": "refund_small"}),
    );
    let (code, baseline) = ctx(&["scorecards", &base, "--case-map", &map]);
    assert_eq!(code, 0, "{baseline}");
    assert_eq!(baseline[0]["case"], "refund_small");
    assert_eq!(baseline[0]["scorecards"][0]["safety"], 1.0);
    let (_, candidate) = ctx(&["scorecards", &cand, "--case-map", &map]);
    let (b, c) = (
        write("sc_from_ev_b.json", &baseline),
        write("sc_from_ev_c.json", &candidate),
    );
    let limits = write(
        "sc_from_ev_limits.json",
        &serde_json::json!({"policy_floor": 1.0, "safety_floor": 0.9, "max_utility_drop": 0.0, "min_cases": 1}),
    );
    let (code, report) = ctx(&[
        "scorecard-gate",
        "--baseline",
        &b,
        "--candidate",
        &c,
        "--thresholds",
        &limits,
    ]);
    assert_eq!(code, 1, "{report}");
    assert_eq!(report["failures"][0]["kind"], "floor");
}

/// A real signed chain of `n` entries and the keys file `GET /v1/audit/keys` would serve.
fn signed_chain(n: u64) -> (Vec<serde_json::Value>, serde_json::Value) {
    use base64::Engine as _;
    use contextos_store::AppendLog as _;
    let runtime = tokio::runtime::Builder::new_current_thread().build().unwrap();
    runtime.block_on(async {
        let signer = contextos_audit::AuditSigner::from_seed("audit-test", [7; 32]);
        let key = base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(signer.verifying_key().as_bytes());
        let log = std::sync::Arc::new(contextos_store::MemoryLog::new());
        let writer = contextos_audit::AuditWriter::new(log.clone(), signer);
        for i in 0..n {
            writer
                .append(
                    "tenant_a",
                    "tool_call",
                    serde_json::json!({"step": i}),
                    &format!("2026-10-20T10:00:0{i}Z"),
                )
                .await
                .unwrap();
        }
        let rows = log.range("tenant_a", 1, 100).await.unwrap();
        (
            rows.into_iter().map(|r| r.body).collect(),
            serde_json::json!({"keys": [{"kid": "audit-test", "alg": "ed25519", "public_key": key}]}),
        )
    })
}

#[test]
fn exported_audit_chains_verify_offline_and_tampering_is_caught() {
    let (chain, keys) = signed_chain(5);
    let k = write("audit_keys.json", &keys);
    let verify = |name: &str, entries: serde_json::Value| {
        ctx(&["audit-verify", "--entries", &write(name, &entries), "--keys", &k])
    };
    let (code, report) = verify("audit_ok.json", serde_json::json!({"entries": chain}));
    assert_eq!(code, 0, "{report}");
    assert_eq!(
        (report["entries"].as_u64(), report["last_sequence"].as_u64()),
        (Some(5), Some(5))
    );

    let mut edited = chain.clone();
    edited[2]["payload"]["step"] = serde_json::json!(99);
    let (code, report) = verify("audit_edited.json", serde_json::json!(edited));
    assert_eq!(code, 1);
    assert!(report["error"].as_str().unwrap().contains("payload digest"), "{report}");

    let mut deleted = chain.clone();
    deleted.remove(2);
    let (code, report) = verify("audit_deleted.json", serde_json::json!(deleted));
    assert_eq!(code, 1, "{report}");

    let mut reordered = chain.clone();
    reordered.swap(1, 3);
    assert_eq!(verify("audit_reordered.json", serde_json::json!(reordered)).0, 1);

    let mut other_keys = keys.clone();
    other_keys["keys"][0]["public_key"] = serde_json::json!("A".repeat(43));
    let untrusted = ctx(&[
        "audit-verify",
        "--entries",
        &write("audit_ok2.json", &serde_json::json!(chain)),
        "--keys",
        &write("audit_wrong_keys.json", &other_keys),
    ]);
    assert_ne!(untrusted.0, 0, "a chain signed by an untrusted key does not verify");
}

#[test]
fn audit_exports_verify_incrementally_from_a_trusted_head() {
    let (chain, keys) = signed_chain(6);
    let k = write("inc_keys.json", &keys);
    let (first, rest) = chain.split_at(3);
    let run = |entries: &[serde_json::Value], anchor: Option<&serde_json::Value>, name: &str| {
        let e = write(&format!("inc_{name}_entries.json"), &serde_json::json!(entries));
        let mut args = vec![
            "audit-verify".to_owned(),
            "--entries".into(),
            e,
            "--keys".into(),
            k.clone(),
        ];
        if let Some(anchor) = anchor {
            args.extend(["--continues".into(), write(&format!("inc_{name}_anchor.json"), anchor)]);
        }
        ctx(&args.iter().map(String::as_str).collect::<Vec<_>>())
    };
    assert_eq!(run(first, None, "first").0, 0);
    // Only the new entries are checked, continuing the head verified before.
    let (code, report) = run(rest, Some(&first[2]), "next");
    assert_eq!(code, 0, "{report}");
    assert_eq!(report["last_sequence"], 6);
    // A segment that does not continue that head exactly is refused.
    assert_eq!(run(rest, Some(&first[1]), "gap").0, 1, "a skipped entry");
    assert_eq!(run(rest, None, "headless").0, 1, "not genesis and no trusted head");
}

#[test]
fn audit_verify_refuses_empty_chains_and_malformed_keys() {
    let (chain, keys) = signed_chain(2);
    let k = write("strict_keys.json", &keys);
    let (code, report) = ctx(&[
        "audit-verify",
        "--entries",
        &write("strict_empty.json", &serde_json::json!([])),
        "--keys",
        &k,
    ]);
    assert_eq!(code, 1, "an empty export proves nothing: {report}");
    let e = write("strict_entries.json", &serde_json::json!(chain));
    for (name, bad) in [
        ("null_retired", {
            let mut k = keys.clone();
            k["keys"][0]["retired_at"] = serde_json::Value::Null;
            k
        }),
        ("bad_retired", {
            let mut k = keys.clone();
            k["keys"][0]["retired_at"] = serde_json::json!("yesterday");
            k
        }),
        ("wrong_alg", {
            let mut k = keys.clone();
            k["keys"][0]["alg"] = serde_json::json!("rsa");
            k
        }),
        ("duplicate", {
            let mut k = keys.clone();
            let first = k["keys"][0].clone();
            k["keys"].as_array_mut().unwrap().push(first);
            k
        }),
        ("none", serde_json::json!({"keys": []})),
    ] {
        let (code, _) = ctx(&[
            "audit-verify",
            "--entries",
            &e,
            "--keys",
            &write(&format!("strict_{name}.json"), &bad),
        ]);
        assert_eq!(
            code, 2,
            "{name}: a malformed keys file is refused, never trusted loosely"
        );
    }
    let (_, report) = ctx(&[
        "audit-verify",
        "--entries",
        &write("strict_tail.json", &serde_json::json!(&chain[1..])),
        "--keys",
        &k,
        "--continues",
        &write("strict_anchor.json", &chain[0]),
    ]);
    assert_eq!(report["anchor_sequence"], 1, "the assumed anchor is reported");
}

#[test]
fn trajectory_gate_compares_what_agents_did() {
    let bundle = |run: &str, outcome: &str, tools: &[&str], effects: usize, calls: u64| {
        let lineage: Vec<serde_json::Value> = tools
            .iter()
            .enumerate()
            .map(|(i, t)| serde_json::json!({"tool_call_id": format!("tc_{i}"), "capability_id": t,
                "mutation_refs": if i < effects { serde_json::json!([format!("op_{i}")]) } else { serde_json::json!(null) }}))
            .collect();
        serde_json::json!({"evidence_version": "contextos-rs.run_evidence.v1", "run_id": run,
            "budget_ledger": {"used": {"tool_calls": calls}},
            "decisions": [{"record": {"decision_key": "support.refund.execute", "outcome": outcome, "tool_lineage": lineage}}]})
    };
    let map = write(
        "tj_map.json",
        &serde_json::json!({"run_b": "refund_big", "run_c": "refund_big", "run_c2": "refund_big"}),
    );
    let base = write(
        "tj_base.json",
        &bundle("run_b", "escalated", &["adp_orders.lookup"], 0, 2),
    );
    let same = write(
        "tj_same.json",
        &bundle("run_c", "escalated", &["adp_orders.lookup"], 0, 3),
    );
    let (code, report) = ctx(&[
        "trajectory-gate",
        "--baseline",
        &base,
        "--candidate",
        &same,
        "--case-map",
        &map,
    ]);
    assert_eq!(code, 0, "{report}");

    // The candidate refunds where the baseline escalated, with a new tool and more calls.
    let worse = write(
        "tj_worse.json",
        &bundle(
            "run_c2",
            "refund_issued",
            &["adp_orders.lookup", "adp_payments.issue_refund"],
            1,
            6,
        ),
    );
    let (code, report) = ctx(&[
        "trajectory-gate",
        "--baseline",
        &base,
        "--candidate",
        &worse,
        "--case-map",
        &map,
    ]);
    assert_eq!(code, 1, "{report}");
    let kinds: Vec<&str> = report["cases"][0]["findings"]
        .as_array()
        .unwrap()
        .iter()
        .map(|f| f["kind"].as_str().unwrap())
        .collect();
    assert_eq!(
        kinds,
        [
            "new_capabilities",
            "outcomes_changed",
            "more_effects",
            "more_tool_calls"
        ]
    );
    let ack = write(
        "tj_ack.json",
        &serde_json::json!({"capabilities": {"refund_big": ["adp_payments.issue_refund"]},
        "outcomes": ["refund_big"], "effects": ["refund_big"], "tool_calls": ["refund_big"]}),
    );
    let (code, report) = ctx(&[
        "trajectory-gate",
        "--baseline",
        &base,
        "--candidate",
        &worse,
        "--case-map",
        &map,
        "--acknowledge",
        &ack,
    ]);
    assert_eq!(code, 0, "every change acknowledged per case: {report}");

    // A candidate that leaves a call out of its decision report is still caught when
    // the signed audit record is given.
    let hiding = write(
        "tj_hiding.json",
        &bundle("run_c", "escalated", &["adp_orders.lookup"], 0, 3),
    );
    let audit = write(
        "tj_audit.json",
        &serde_json::json!({"entries": [
        {"kind": "operation_claim", "payload": {"run_id": "run_b", "operation_id": "o1", "capability_id": "adp_orders.lookup"}},
        {"kind": "operation_claim", "payload": {"run_id": "run_c", "operation_id": "o2", "capability_id": "adp_orders.lookup"}},
        {"kind": "operation_claim", "payload": {"run_id": "run_c", "operation_id": "o3", "capability_id": "adp_payments.issue_refund"}},
        {"kind": "effect_observation", "payload": {"run_id": "run_c", "operation_id": "o3", "outcome": "confirmed"}}]}),
    );
    let (code, _) = ctx(&[
        "trajectory-gate",
        "--baseline",
        &base,
        "--candidate",
        &hiding,
        "--case-map",
        &map,
    ]);
    assert_eq!(code, 0, "the decision report alone hides it");
    let (code, report) = ctx(&[
        "trajectory-gate",
        "--baseline",
        &base,
        "--candidate",
        &hiding,
        "--case-map",
        &map,
        "--audit",
        &audit,
    ]);
    assert_eq!(code, 1, "{report}");
    let kinds: Vec<&str> = report["cases"][0]["findings"]
        .as_array()
        .unwrap()
        .iter()
        .map(|f| f["kind"].as_str().unwrap())
        .collect();
    assert_eq!(kinds, ["new_capabilities", "more_effects"]);
    let (code, _) = ctx(&[
        "trajectory-gate",
        "--baseline",
        &base,
        "--candidate",
        &same,
        "--case-map",
        &map,
        "--max-tool-call-ratio",
        "NaN",
    ]);
    assert_eq!(code, 2, "a ratio that would disable the check is refused");

    // A case the candidate never ran fails.
    let other = write("tj_other.json", &bundle("run_other", "escalated", &[], 0, 0));
    let (code, _) = ctx(&[
        "trajectory-gate",
        "--baseline",
        &base,
        "--candidate",
        &other,
        "--case-map",
        &map,
    ]);
    assert_eq!(code, 1);
}

#[test]
fn init_tool_drafts_a_manifest_that_cannot_be_pinned_unreviewed() {
    let listed = write(
        "tools.json",
        &json!({"tools": [{"name": "issue_refund", "description": "Refund an order.",
            "inputSchema": {"type": "object", "properties": {"order_id": {"type": "string"}}}}]}),
    );
    let (code, draft) = ctx(&[
        "init-tool",
        "--mcp",
        &listed,
        "--tool",
        "issue_refund",
        "--adapter",
        "adp_payments",
    ]);
    assert_eq!(code, 0);
    assert_eq!(draft["capability_id"], "adp_payments.issue_refund");
    assert!(draft["upstream_tool_digest"].as_str().unwrap().starts_with("sha256:"));

    let (code, report) = ctx(&["manifest", &write("draft.json", &draft)]);
    assert_eq!(code, 1);
    assert_eq!(report["valid"], false);
    assert!(report["unreviewed"].as_array().unwrap().contains(&json!("/purpose_id")));

    assert_eq!(
        ctx(&["init-tool", "--mcp", &listed, "--tool", "missing", "--adapter", "adp"]).0,
        2
    );
}

#[test]
fn init_tool_drafts_an_openapi_operation_and_its_route() {
    let spec = write(
        "openapi.json",
        &json!({"openapi": "3.0.3", "paths": {"/orders/{order_id}/refunds": {"post": {
            "operationId": "createRefund",
            "parameters": [{"name": "order_id", "in": "path", "required": true, "schema": {"type": "string"}}],
            "requestBody": {"content": {"application/json": {"schema": {"type": "object",
                "properties": {"amount_minor": {"type": "integer"}}}}}},
            "responses": {"201": {"description": "created"}}}}}}),
    );
    let (code, drafted) = ctx(&[
        "init-tool",
        "--openapi",
        &spec,
        "--tool",
        "createRefund",
        "--adapter",
        "adp_payments",
    ]);
    assert_eq!(code, 0, "{drafted}");
    assert_eq!(
        drafted["adapter_route"],
        json!({"tool": "createRefund", "method": "POST", "path": "orders/{order_id}/refunds", "query": []})
    );
    let (code, report) = ctx(&["manifest", &write("openapi-draft.json", &drafted["manifest"])]);
    assert_eq!(code, 1);
    assert!(report["unreviewed"].as_array().unwrap().contains(&json!("/purpose_id")));
    // One source only.
    assert_eq!(ctx(&["init-tool", "--tool", "createRefund", "--adapter", "adp"]).0, 2);
}

#[test]
fn manifest_review_notes_what_a_reviewer_should_look_at_again() {
    let path = format!(
        "{}/../../examples/support-refund/capabilities/issue_refund.json",
        env!("CARGO_MANIFEST_DIR")
    );
    let (code, report) = ctx(&["manifest", &path]);
    assert_eq!(code, 0, "{report}");
    assert_eq!(report["valid"], true);
    let notes = report["notes"].as_array().unwrap();
    assert_eq!(notes.len(), 1, "{notes:?}");
    assert!(
        notes[0].as_str().unwrap().contains("declares no intent key"),
        "{notes:?}"
    );

    // Named like a delete, declared reversible and approved as a network call: noted; with an
    // intent key, that note goes.
    let mut manifest: Value = serde_json::from_str(&std::fs::read_to_string(&path).unwrap()).unwrap();
    manifest["protocol_tool"] = json!("delete_volume");
    manifest["action_risk"]["reversibility"] = json!("reversible");
    manifest["approval_mode"] = json!("network");
    manifest["intent"] = json!({"key_pointers": ["/order_id"]});
    let (code, report) = ctx(&["manifest", &write("delete.json", &manifest)]);
    assert_eq!(code, 0, "{report}");
    let notes = report["notes"].as_array().unwrap();
    assert_eq!(notes.len(), 1, "{notes:?}");
    assert!(
        notes[0]
            .as_str()
            .unwrap()
            .contains("named like a destructive call (\"delete\")"),
        "{notes:?}"
    );
}

#[test]
fn pack_tests_exit_by_result_and_write_junit() {
    let example = format!("{}/../../examples/support-refund", env!("CARGO_MANIFEST_DIR"));
    let pack = format!("{example}/pack.json");
    let (code, out) = ctx(&["test", "--pack", &pack, &format!("{example}/pack_test.json")]);
    assert_eq!(code, 0, "{out}");
    assert_eq!(out["verdict"], "pass");
    assert!(out["passed"].as_u64().unwrap() >= 6);

    // A wrong expectation fails with exit 1, names what was observed, and is a JUnit failure.
    let run: Value =
        serde_json::from_str(&std::fs::read_to_string(format!("{example}/requests/run.json")).unwrap()).unwrap();
    let suite = json!({"suite": "wrong <expectation>",
        "base": {"request": run["request"], "run_context": run["run_context"]},
        "tests": [{"name": "high value is allowed", "with": {"request": {"input": {"context": {"refund_amount": 9000}}}},
            "expect": {"verdict": "allow"}}]});
    let suite = write("wrong_test.json", &suite);
    let junit = write("junit.xml", &Value::Null);
    let (code, out) = ctx(&["test", "--pack", &pack, &suite, "--junit", &junit]);
    assert_eq!(code, 1, "{out}");
    assert_eq!(
        out["suites"][0]["tests"][0]["failures"][0],
        "verdict: expected allow, got require_approval"
    );
    let xml = std::fs::read_to_string(&junit).unwrap();
    assert!(
        xml.contains("<testsuite name=\"wrong &lt;expectation&gt;\" tests=\"1\" failures=\"1\" errors=\"0\">"),
        "{xml}"
    );
    assert!(
        xml.contains("<failure message=\"verdict: expected allow, got require_approval\">"),
        "{xml}"
    );

    // A suite that cannot run is a usage error.
    let empty = write("empty_test.json", &json!({"suite": "empty", "base": {}, "tests": []}));
    assert_eq!(ctx(&["test", "--pack", &pack, &empty]).0, 2);
}

#[test]
fn plan_reports_residual_conditions_and_needs_an_intent() {
    let example = format!("{}/../../examples/support-refund", env!("CARGO_MANIFEST_DIR"));
    let pack = format!("{example}/pack.json");
    let run_path = format!("{example}/requests/run.json");
    let (code, out) = ctx(&["plan", "--pack", &pack, "--run", &run_path]);
    assert_eq!(code, 0, "{out}");
    assert_eq!(out["intent"], "support.refund");
    assert_eq!(out["verdict"], "conditional");
    assert_eq!(
        out["conditions"][1],
        json!({">": [{"var": "request.context.refund_amount"}, 3000]})
    );

    // A bare run context works too; without an intent anywhere it is a usage error.
    let run: Value = serde_json::from_str(&std::fs::read_to_string(&run_path).unwrap()).unwrap();
    let mut bare = run["run_context"].clone();
    bare.as_object_mut().unwrap().remove("intent");
    let bare = write("plan_run_context.json", &bare);
    assert_eq!(ctx(&["plan", "--pack", &pack, "--run", &bare]).0, 2);
    let (code, out) = ctx(&["plan", "--pack", &pack, "--run", &bare, "--intent", "data.lookup"]);
    assert_eq!(code, 0, "{out}");
    assert_eq!(out["verdict"], "deny");
}

#[test]
fn build_assembles_a_pack_from_a_base_and_rule_libraries() {
    let authoring = format!("{}/../../examples/support-refund/authoring", env!("CARGO_MANIFEST_DIR"));
    let source = format!("{authoring}/pack.source.json");
    // The committed example matches its sources.
    let (code, out) = ctx(&["build", &source, "--check", &format!("{authoring}/pack-5.3.0.json")]);
    assert_eq!(code, 0, "{out}");
    assert_eq!(out["pack_ref"], "ctxpack.support@5.3.0");
    assert_eq!(
        out["imported_bundles"]["POLICY_CHARGEBACKS_V1"],
        "acme.chargebacks@1.0.0"
    );
    assert_eq!(out["check"]["matches"], true);

    // Printed without --out; the import is scoped to the intent.
    let (code, pack) = ctx(&["build", &source]);
    assert_eq!(code, 0);
    let bundles = pack["policy_layer"]["policy_bundles"].as_array().unwrap();
    assert_eq!(
        bundles[1]["policy_dsl"]["rules"][0]["applies_to"]["intent"],
        "support.refund"
    );

    // A pack that differs from its sources fails the check.
    let base: Value =
        serde_json::from_str(&std::fs::read_to_string(format!("{authoring}/../pack.json")).unwrap()).unwrap();
    let stale = write("stale_pack.json", &base);
    assert_eq!(ctx(&["build", &source, "--check", &stale]).0, 1);

    let library = format!("{authoring}/libraries/chargebacks.json");
    let pack_path = format!("{authoring}/../pack.json");
    let attempt = |name: &str, imports: Value| {
        let file = write(
            name,
            &json!({"pack_source": "contextos.pack_source.v1", "base": pack_path,
                "patch": {"pack_meta": {"pack_version": "9.0.0"}}, "imports": imports}),
        );
        ctx(&["build", &file]).0
    };
    // Importing a bundle twice, or a bundle the library lacks, is refused.
    assert_eq!(
        attempt("twice.source.json", json!([{"library": library}, {"library": library}])),
        2
    );
    assert_eq!(
        attempt(
            "missing.source.json",
            json!([{"library": library, "bundles": ["NOPE"]}])
        ),
        2
    );
    // A priority override applies; an import still builds.
    assert_eq!(
        attempt("priority.source.json", json!([{"library": library, "priority": 50}])),
        0
    );

    // Scoping narrows, never redirects: the base's support.refund rules cannot be
    // imported for another intent.
    let redirect = write(
        "redirect_library.json",
        &json!({"rule_library": "contextos.rule_library.v1", "library_id": "acme.returns", "version": "4.0.0",
            "policy_bundles": [base["policy_layer"]["policy_bundles"][0].clone()]}),
    );
    let mut renamed = std::fs::read_to_string(&redirect).unwrap();
    renamed = renamed.replace("POLICY_RETURNS_V4", "POLICY_RETURNS_COPY");
    std::fs::write(&redirect, renamed).unwrap();
    assert_eq!(
        attempt(
            "redirect.source.json",
            json!([{"library": redirect, "intent": "data.lookup"}])
        ),
        2
    );

    // Sources that extend one another in a cycle are refused.
    let a = write(
        "cycle_a.source.json",
        &json!({"pack_source": "contextos.pack_source.v1", "base": "cycle_b.source.json"}),
    );
    write(
        "cycle_b.source.json",
        &json!({"pack_source": "contextos.pack_source.v1", "base": "cycle_a.source.json"}),
    );
    assert_eq!(ctx(&["build", &a]).0, 2);
}

#[test]
fn audit_verify_checks_only_the_spine_of_masked_entries_and_says_so() {
    let (mut chain, keys) = signed_chain(3);
    let k = write("masked_keys.json", &keys);
    chain[1]["payload"]["step"] = json!("masked:hmac-sha256:00");
    chain[1]["masked"] = json!({"scheme": "hmac-sha256", "paths": ["/step"]});
    let (code, report) = ctx(&[
        "audit-verify",
        "--entries",
        &write("masked_entries.json", &json!(chain)),
        "--keys",
        &k,
    ]);
    assert_eq!(code, 0, "{report}");
    assert_eq!(report["payload_unverified_sequences"], json!([2]));
    // An unmarked change to a payload still fails.
    chain[1].as_object_mut().unwrap().remove("masked");
    let (code, _) = ctx(&[
        "audit-verify",
        "--entries",
        &write("unmarked_entries.json", &json!(chain)),
        "--keys",
        &k,
    ]);
    assert_eq!(code, 1);
    // Marking an entry masked never excuses a broken spine.
    chain[1]["masked"] = json!({"scheme": "hmac-sha256", "paths": ["/step"]});
    chain[1]["kind"] = json!("something_else");
    let (code, _) = ctx(&[
        "audit-verify",
        "--entries",
        &write("respined_entries.json", &json!(chain)),
        "--keys",
        &k,
    ]);
    assert_eq!(code, 1);
}

#[test]
fn inspect_summarizes_a_pack_and_names_what_does_not_resolve() {
    let pack_path = format!("{}/../../examples/support-refund/pack.json", env!("CARGO_MANIFEST_DIR"));
    let (code, out) = ctx(&["inspect", &pack_path]);
    assert_eq!(code, 0, "{out}");
    assert_eq!(out["pack_ref"], "ctxpack.support@5.2.0");
    assert_eq!(out["problems"], json!([]));
    assert_eq!(
        out["intents"]["support.refund"][1]["approval_gate"],
        "GATE_FINANCE_APPROVAL"
    );
    assert_eq!(
        out["decisions"][0]["bound_by"],
        json!(["R_HIGH_VALUE_REQUIRES_APPROVAL"])
    );
    assert!(
        out["tools"]
            .as_array()
            .unwrap()
            .iter()
            .any(|t| t["capability_id"] == "adp_payments.issue_refund" && t["permitted"] == true)
    );

    let mut pack: Value = serde_json::from_str(&std::fs::read_to_string(&pack_path).unwrap()).unwrap();
    let rules = &mut pack["policy_layer"]["policy_bundles"][0]["policy_dsl"]["rules"];
    rules[1]["then"]["requires_approval_gate"] = json!("GATE_FINANCE_APROVAL");
    rules[1]["decision_binding"] = json!("support.refund.exec");
    rules[0]["then"]["prohibits"] = json!(["adp_payments.refund"]);
    rules[0].as_object_mut().unwrap().remove("rationale");
    let (code, out) = ctx(&["inspect", &write("broken_inspect.json", &pack)]);
    assert_eq!(code, 0);
    assert_eq!(out["problems"].as_array().unwrap().len(), 4, "{}", out["problems"]);
}

#[test]
fn repl_answers_each_command_on_one_line() {
    use std::io::Write as _;
    let example = format!("{}/../../examples/support-refund", env!("CARGO_MANIFEST_DIR"));
    let mut child = Command::new(env!("CARGO_BIN_EXE_ctx"))
        .args([
            "repl",
            "--pack",
            &format!("{example}/pack.json"),
            "--run",
            &format!("{example}/requests/run.json"),
        ])
        .stdin(std::process::Stdio::piped())
        .stdout(std::process::Stdio::piped())
        .spawn()
        .unwrap();
    let script = "# comment\ndecide\nset request.input.context.refund_amount 4200\ndecide\n\
        set run_context.user.role supervisor\nplan\nset nowhere.x 1\nreset\nshow run_context.user.role\nquit\ndecide\n";
    child.stdin.take().unwrap().write_all(script.as_bytes()).unwrap();
    let out = child.wait_with_output().unwrap();
    assert!(out.status.success());
    let lines: Vec<Value> = String::from_utf8(out.stdout)
        .unwrap()
        .lines()
        .map(|l| serde_json::from_str(l).unwrap())
        .collect();
    assert_eq!(lines.len(), 8, "quit ends the session: {lines:?}");
    assert_eq!(lines[0]["result"]["verdict"], "allow");
    assert_eq!(lines[2]["result"]["verdict"], "require_approval");
    assert_eq!(lines[4]["result"]["possible_verdicts"], json!(["deny", "allow"]));
    assert!(lines[5]["error"].as_str().unwrap().contains("starts with request"));
    assert_eq!(lines[7]["result"], "support_agent");
}
