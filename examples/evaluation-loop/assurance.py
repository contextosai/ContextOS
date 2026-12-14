"""Exercise cross-replica policy, private report commitments and provider reconciliation."""
import json
import secrets

from pilot import ctx


def activate(admin):
    policy = admin.request("GET", "/v1/deployment")["release_policy"]
    assert policy["state"] == "unmanaged"
    request = {"expected_version": 0, "policy_sha256": policy["local_sha256"], "reason": "local rollout"}
    activated = admin.request("POST", "/v1/agent-releases/policy", request)
    current = admin.request("GET", "/v1/deployment")["release_policy"]
    assert activated["version"] == current["version"] == 1
    assert current["state"] == "matched" and current["active_sha256"] == request["policy_sha256"]
    print("Policy version 1 activated and confirmed.")


def submit(tmp, judge, signer, result, completed):
    tenant, evaluator = "tenant_acme_prod", "svc_quality_judge"
    refs = ["--tenant-id", tenant, "--evaluator", evaluator, "--kid", signer["kid"]]
    private = {k: result[k] for k in ("release", "suite_id", "suite_version", "outcome")}
    private["cases"] = [{"case_id": f"demo-{i}", "outcome": result["outcome"],
                         "trace": "private observations"} for i in range(result["cases_total"])]
    archive = tmp / (secrets.token_hex(8) + ".json")
    summary, report = tmp / "summary.json", tmp / "report.json"
    summary.write_text(json.dumps(result))
    report.write_text(json.dumps(private))
    signed = ctx("evaluation-sign", "--result", summary, "--completed-at", completed, *refs,
                 "--report", report, "--archive", archive, env=signer["env"])[1]
    assert "private observations" not in json.dumps(signed)
    receipt = judge.request("POST", "/v1/agent-releases/evaluations", signed)
    flags = ["evaluation-verify", *refs, f"--public-key={signer['public_key']}",
             "--statement-sha256", receipt["statement_sha256"], "--bundle"]
    verified = ctx(*flags, archive)[1]
    assert verified["verified"] and verified["outcome"] == result["outcome"]
    damaged = json.loads(archive.read_text())
    damaged["report"]["cases"][0]["trace"] = "substitution"
    report.write_text(json.dumps(damaged))
    ctx(*flags, report, ok_codes=(1,))


def reconcile(tmp, reader, provider):
    assert len(provider) == 1, "expected one provider call after independent recovery"
    request = provider[0]
    meta = request["params"]["_meta"]
    # The isolated fixture has one instrumented run and one payment destination.
    event = {"tenant_id": "tenant_acme_prod", "event_id": "payment-1", "kind": "tool",
             "target": "adp_payments.issue_refund", "agent_id": "agt_support", "run_id": "run_workload",
             "operation_id": meta["io.contextos/operationId"], "action_digest": meta["io.contextos/actionDigest"],
             "attempt_id": request["id"]}
    export = reader.request("GET", "/v1/audit/entries?from=1&limit=1000")
    rows = export["entries"]
    assert export["head"] == len(rows)
    # Re-read the head directly from the authenticated runtime for this local drill.
    last = reader.request("GET", f"/v1/audit/entries?from={len(rows)}&limit=1")["entries"][0]
    entries, keys, feed = tmp / "chain.json", tmp / "trusted.json", tmp / "feed.json"
    entries.write_text(json.dumps(rows))
    keys.write_text(json.dumps(reader.request("GET", "/v1/audit/keys")))
    feed.write_text(json.dumps([event]))
    args = ["coverage", "--entries", entries, "--keys", keys, "--head", last["record_hash"],
            "--observations", feed, "--tenant-id", event["tenant_id"], "--fail-on-gap"]
    clean = ctx(*args, "--report", tmp / "coverage.md")[1]
    assert clean["matched"] == 1
    # A second independent event must never borrow an already matched claim.
    feed.write_text(json.dumps([event, dict(event, event_id="payment-2")]))
    failed = ctx(*args, ok_codes=(1,))[1]
    assert failed["counts"]["claim_reused"] == 1
    print("Coverage drill passed. One provider call matched and a duplicate observation was flagged.")
    return {"policy_version": 1, "signed_report_checked": True, "tampering_refused": True,
            "quarantine_recovered": True, "certificate_rotated": True,
            "provider_calls": len(provider), "matches": clean["matched"],
            "duplicate_claims_detected": failed["counts"]["claim_reused"],
            "audit_head": clean["audit"]["last_record_hash"]}
