"""Local mTLS demonstration. This fixture plays verifier and evaluator in one
test process. In production both issuers run separately from the executor.
"""
import argparse
import asyncio
import assurance
import hashlib
import json
import os
from datetime import datetime, timedelta, timezone
from pathlib import Path
import secrets
import socket
import threading
from urllib.request import Request, urlopen
from urllib.error import HTTPError, URLError
import ssl
import subprocess
import tempfile
import time

from pilot import (BIN, EXAMPLE, JUDGE_KEY, KEY, ROOT, Client, ContextOSHTTPError,
                   ctx, dev_config, dev_services, run_body, snapshot)
from contextos.aio import AsyncClient


def digest(data):
    return "sha256:" + hashlib.sha256(data).hexdigest()


def certificates(tmp):
    """One ephemeral CA and separate certificates for Tower and the two executors."""
    def openssl(*args):
        subprocess.run(["openssl", *args], cwd=tmp, check=True, capture_output=True)

    openssl("req", "-newkey", "rsa:2048", "-nodes", "-x509", "-days", "1", "-subj", "/CN=Demo CA",
            "-out", "ca.pem", "-keyout", "ca.key")
    for name in ["server", "agent", "other", "tower"]:
        san = "IP:127.0.0.1" if name == "server" else "URI:spiffe://contextos/agents/support"
        if name == "tower":
            san = "URI:spiffe://contextos/observers/tower"
        (tmp / "extensions").write_text(f"subjectAltName={san}\n")
        openssl("req", "-newkey", "rsa:2048", "-nodes", "-subj", f"/CN={name}",
                "-out", f"{name}.csr", "-keyout", f"{name}.key")
        openssl("x509", "-req", "-in", f"{name}.csr", "-CA", "ca.pem", "-CAkey", "ca.key",
                "-CAcreateserial", "-days", "1", "-extfile", "extensions", "-out", f"{name}.pem")


def identity(tmp, name):
    tls = ssl.create_default_context(cafile=str(tmp / "ca.pem"))
    tls.load_cert_chain(str(tmp / f"{name}.pem"), str(tmp / f"{name}.key"))
    return tls


def iso(t):
    return t.isoformat(timespec="microseconds").replace("+00:00", "Z")


def issue(tmp, signer, command, data, *args):
    path = tmp / "input.json"
    path.write_text(json.dumps(data))
    option = "--claims" if command == "workload-sign" else "--result"
    return ctx(command, option, path, "--kid", signer["kid"], *args, env=signer["env"])[1]


def signer(command, kid, variable):
    env = {**os.environ, variable: secrets.token_hex(32)}
    key = ctx(command, "--public-key", "--kid", kid, env=env)[1]
    return {**key, "env": env}


def verify_incident(tmp, run, tower_url, inbox, viewer, operator, receipt):
    incident_id = receipt["escalation_id"]
    path = f"/runtime/{incident_id}/incident-export"
    for _ in range(100):
        if any(row["escalation_id"] == incident_id and row["closed"] and row["tower_linked"]
               for row in inbox(operator)["recoveries"]):
            break
        time.sleep(0.1)
    else:
        raise AssertionError("Tower did not collect recovery and closure")
    assert not inbox(viewer)["recoveries"]
    for endpoint in (path, path + "/with-review"):
        try:
            inbox(viewer, endpoint, {})
            raise AssertionError("viewer exported restricted evidence")
        except HTTPError as refused:
            assert refused.code == 403
            refused.close()
    bundle = inbox(operator, path, {})
    assert sum(entry["payload"] is not None for entry in bundle["entries"]) == 6
    assert "client_cert_sha256" not in json.dumps(bundle)
    # Get keys over the runtime's own authenticated connection, independently
    # of the bundle. A real auditor should provision their key set separately.
    keys = tmp / "audit-keys.json"
    keys.write_text(json.dumps(run.client.request("GET", "/v1/audit/keys")))
    entries = tmp / "audit.json"
    entries.write_text(json.dumps(run.client.request("GET", "/v1/audit/entries")))
    trust = ["--keys", keys, "--tenant-id", "tenant_acme_prod", "--escalation-id", incident_id]
    assert ctx("incident-export", "--entries", entries, *trust)[1] == bundle
    # An auditor who already checked the prefix can export just the new page.
    chain = json.loads(entries.read_text())["entries"]
    start = bundle["entries"][0]["sequence"] - 1
    assert start > 0
    anchor = tmp / "anchor.json"
    anchor.write_text(json.dumps(chain[start - 1]))
    entries.write_text(json.dumps(chain[start:]))
    assert ctx("incident-export", "--entries", entries, "--continues", anchor, *trust)[1] == bundle
    file = tmp / "incident.json"
    file.write_text(json.dumps(bundle))
    report = ctx("incident-verify", "--bundle", file, *trust)[1]
    assert report["verified"] and report["authorization_sequence"] == receipt["authorization_sequence"]
    assert report["reviewer"] == "svc_oncall" and report["revision"] == 2
    journal = Request(tower_url + "/api/journal", headers={"Authorization": f"Bearer {operator}"})
    with urlopen(journal, timeout=3) as response:
        exports = [e["payload"] for e in json.load(response)["entries"] if e["kind"] == "workload_incident_exported"]
    assert len(exports) == 1 and exports[0]["bundle_sha256"] == report["bundle_sha256"]
    assert exports[0]["by"] == "independent_operator"
    pinned = ["incident-verify", "--bundle", file, *trust, "--expected-sha256"]
    assert ctx(*pinned, exports[0]["bundle_sha256"])[1] == report
    assert not ctx(*pinned, digest(b"different"), ok_codes=(1,))[1]["verified"]
    combined = inbox(operator, path + "/with-review", {})
    assert combined["entries"] == bundle["entries"]
    assert sum(e["payload"] is not None for e in combined["journal_entries"]) == 2
    journal_file = tmp / "journal.json"
    with urlopen(journal, timeout=3) as response:
        journal_page = json.load(response)
        journal_file.write_text(json.dumps(journal_page))
    tower_keys = tmp / "tower-keys.json"
    with urlopen(tower_url + "/api/journal/keys", timeout=3) as response:
        tower_keys.write_bytes(response.read())
    both = [*trust, "--source", "runtime", "--tower-keys", tower_keys]
    exported = ctx("incident-export", "--entries", entries, "--continues", anchor,
                   "--journal", journal_file, *both)[1]
    assert exported == combined
    # A runtime-only proof cannot satisfy a request for Tower attribution.
    assert not ctx("incident-verify", "--bundle", file, *both, ok_codes=(1,))[1]["verified"]
    file.write_text(json.dumps(combined))
    export_note = next(e["payload"] for e in journal_page["entries"] if e["kind"] == "workload_incident_exported"
                       and e["payload"]["incident_version"] == combined["incident_version"])
    linked = ctx("incident-verify", "--bundle", file, *both, "--require-tower-approval",
                 "--expected-sha256", export_note["bundle_sha256"])[1]
    assert linked["tower_approval_enforced"] and linked["tower_authorization"] == receipt["tower_authorization"]
    assert linked["tower_approval_pinned"] and linked["recovery_requirements_sha256"] == receipt["recovery_requirements_sha256"]
    assert ctx("incident-verify", "--bundle", file, *both, "--require-pinned-approval")[1] == linked
    print("Opening policy verified. The original hold required Tower and trusted the signing key.")
    assert linked["verified"] and linked["scope"] == "runtime_and_tower"
    assert linked["tower_reviewer"] == "independent_operator" and linked["tower_role"] == "operator"
    assert linked["reviewer"] == "svc_oncall" and linked["authorization_sequence"] == receipt["authorization_sequence"]
    assert linked["tower_request_sequence"] == receipt["tower_review"]["sequence"]
    assert linked["release_sequence"] == receipt["release_record"]["sequence"]
    combined["journal_entries"][0]["payload"]["by"] = "someone_else"
    file.write_text(json.dumps(combined))
    assert not ctx("incident-verify", "--bundle", file, *both, ok_codes=(1,))[1]["verified"]
    print("Tower review verified. Both chains matched and reviewer substitution was rejected.")

    release = next(e for e in bundle["entries"] if e["kind"] == "workload_quarantine_released")
    release["payload"]["reason"] = "edited after export"
    file.write_text(json.dumps(bundle))
    assert not ctx("incident-verify", "--bundle", file, *trust, ok_codes=(1,))[1]["verified"]
    print("Incident verified offline. Tower and CLI exports matched, and an edited review was rejected.")


def exercise_recovery(tmp, run, evaluate, verify, tower_url, viewer, operator, controller):
    def inbox(token, path="", body=None):
        request = Request(tower_url + "/api/inbox" + path,
                          data=json.dumps(body).encode() if body is not None else None,
                          headers={"Authorization": f"Bearer {token}", "Content-Type": "application/json"})
        with urlopen(request, timeout=3) as response:
            return json.load(response)

    def denied(*reasons):
        try:
            run.reserve_usage("model_call", tokens=1)
            raise AssertionError("reserved usage while trust was lost")
        except ContextOSHTTPError as refused:
            assert refused.status == 403 and refused.code in reasons, refused

    evaluate(False)
    denied("release_unevaluated", "workload_quarantined")
    evaluate(True)
    plan = run.workload_schedule()
    assert plan["reason"] == "quarantined", plan
    hold = plan["workload"]["quarantine"]
    assert hold["reason"] == "release_unevaluated"
    assert "recovery_requirements" not in hold
    stop = threading.Event()

    def observe(event):
        assert event["escalation_id"] == hold["escalation_id"]
        if event["event"] == "renewed":
            stop.set()

    run.maintain_workload(verify, stop=stop, on_event=observe)
    fresh = run.workload_status()
    assert fresh["quarantine"] == hold
    denied("workload_quarantined")
    for _ in range(100):
        review = next((i for i in inbox(viewer)["items"] if i["kind"] == "workload_quarantine"
                       and i["run_id"] == run.run_id and i["agent"]), None)
        if review:
            break
        time.sleep(0.1)
    else:
        raise AssertionError("Tower did not attribute the quarantine")
    proof = review["workload_review"]
    assert proof["state"] == "review_required" and proof["revision"] == 2
    assert proof["tower_required_at_open"]
    assert proof["statement_sha256"] == fresh["current"]["statement_sha256"]
    path = f"/runtime/{review['escalation_id']}/recover-workload"
    request = {"expected_revision": proof["revision"], "executor_generation": proof["executor_generation"],
               "reason": "Reviewed the passing refund suite and fresh platform measurement"}
    assert proof["tower_policy"] == {"source": "runtime", "audience": "demo", "max_age_seconds": 60,
                                     "control_principal": "svc_oncall"}
    try:
        controller.request("POST", f"/v1/escalations/{review['escalation_id']}/recover-workload", request)
        raise AssertionError("control credential alone released a protected run")
    except ContextOSHTTPError as refused:
        assert refused.status == 403 and refused.code == "tower_approval_required", refused
    denied("workload_quarantined")
    unsigned = request
    request = {**request, "expected_tower_policy": proof["tower_policy"],
               "expected_statement_sha256": proof["statement_sha256"]}
    for token, attempt, status in [(viewer, request, 403), (operator, unsigned, 409),
                                   (operator, {**request, "expected_statement_sha256": digest(b"wrong")}, 409),
                                   (operator, {**request, "expected_revision": 1}, 409)]:
        try:
            inbox(token, path, attempt)
            raise AssertionError("Tower released the run without a current independent review")
        except HTTPError as refused:
            assert refused.code == status, refused
            refused.close()
    receipt = inbox(operator, path, request)["escalation"]
    assert receipt["escalation_resolved"] and receipt["authorization_sequence"]
    assert receipt["tower_authorization"] == {"kid": "demo", "policy": proof["tower_policy"]}
    print("Signed approval enforced. The runtime refused the control credential alone.")
    assert "quarantine" not in run.workload_status() and inbox(viewer)["open"] == 0
    print("Quarantine held through remeasurement. Tower required independent operator recovery.")
    verify_incident(tmp, run, tower_url, inbox, viewer, operator, receipt)


def watch(tmp, base, run, claims, verifier, evaluate, tower_seed):
    """Check alerts and independent recovery through a separate Tower."""
    with socket.socket() as listener:
        listener.bind(("127.0.0.1", 0))
        port = listener.getsockname()[1]
    pem = tmp / "observer.pem"
    pem.write_bytes((tmp / "tower.pem").read_bytes() + (tmp / "tower.key").read_bytes())
    viewer = secrets.token_hex(32)
    operator = secrets.token_hex(32)
    config = tmp / "tower.toml"
    config.write_text(f"""
[server]
listen = "127.0.0.1:{port}"
development = true
[journal]
signing_seed_env = "TOWER_JOURNAL_SEED"
key_id = "demo"
[collector]
poll_ms = 200
[[sources]]
id = "runtime"
url = "{base}"
token_env = "TOWER_SOURCE_TOKEN"
control_token_env = "TOWER_CONTROL_TOKEN"
client_identity_file = {json.dumps(str(pem))}
[[api_keys]]
key_sha256 = "{digest(viewer.encode())}"
principal_id = "observer"
roles = ["viewer"]
[[api_keys]]
key_sha256 = "{digest(operator.encode())}"
principal_id = "independent_operator"
roles = ["operator", "viewer"]
""")
    env = {**os.environ, "TOWER_JOURNAL_SEED": tower_seed,
           "TOWER_CONTROL_TOKEN": "dev-ops-0123456789abcdef0123456789abcdef",
           "TOWER_SOURCE_TOKEN": "dev-tower-0123456789abcdef0123456789abcd",
           "CONTEXTOS_CA_BUNDLE": str(tmp / "ca.pem"), "RUST_LOG": "warn"}
    tower_url = f"http://127.0.0.1:{port}"
    request = Request(tower_url + "/api/workload-alerts",
                      headers={"Authorization": f"Bearer {viewer}"})

    def expect(expiring):
        last = None
        for _ in range(100):
            if tower.poll() is not None:
                raise RuntimeError("Tower exited")
            try:
                with urlopen(request, timeout=2) as response:
                    last = json.load(response)
                if last["monitored"] == 1 and not last["stale_sources"] and last["total"] == expiring:
                    assert last["counts"]["expiring"] == expiring
                    return
            except URLError:
                pass
            time.sleep(0.1)
        raise RuntimeError(f"unexpected workload alerts {last}")

    def verify(status):
        ref = tmp / "prior.json"
        ref.write_text(json.dumps(status))
        now = datetime.now(timezone.utc)
        fresh = {**claims, "measured_at": iso(now), "expires_at": iso(now + timedelta(minutes=5))}
        return issue(tmp, verifier, "workload-sign", fresh, "--renew-from", ref)

    stop = threading.Event()

    def observe(event):
        if event["event"] == "renewed":
            assert event["revision"] == 1
            stop.set()

    with subprocess.Popen([str(BIN / "towerd"), "--config", str(config)], env=env, cwd=ROOT) as tower:
        try:
            expect(1)
            assert run.workload_schedule()["reason"] == "expiring"
            run.maintain_workload(verify, stop=stop, on_event=observe)
            expect(0)
            print("Tower flagged the expiring proof and cleared the alert after scheduled renewal.")
            controller = Client(base, env["TOWER_CONTROL_TOKEN"], tls_context=identity(tmp, "tower"))
            exercise_recovery(tmp, run, evaluate, verify, tower_url, viewer, operator, controller)
        finally:
            tower.terminate()


async def exercise(tmp, base, agent, evaluator, verifier, tower_seed):
    tenant = "tenant_acme_prod"
    body = run_body("run_workload", "ord_881")
    # Synthetic local measurement. A production verifier independently checks
    # the running artifact, its identity and the certificate it controls.
    release = {"artifact_type": "agent_release", "artifact_id": "agt_support", "version": "1",
               "sha256": digest(Path(__file__).read_bytes())}
    report = {"release": release, "suite_id": "refunds", "suite_version": "1",
              "outcome": "passed", "cases_passed": 3, "cases_total": 3, "report_ref": "evals://demo/refunds"}
    judge = Client(base, JUDGE_KEY, tls_context=identity(tmp, "other"))

    def evaluate(passed):
        result = report if passed else {**report, "outcome": "failed", "cases_passed": 0}
        assurance.submit(tmp, judge, evaluator, result, iso(datetime.now(timezone.utc)))

    evaluate(True)
    body["contract"]["release_refs"].append(release)
    # Simulate a five-minute proof already in its final third.
    now = datetime.now(timezone.utc) - timedelta(seconds=225)
    claims = {"audience": "demo", "tenant_id": tenant, "agent_id": "agt_support", "run_id": "run_workload",
              "admitted_by": "svc_quickstart", "workload_identity": "spiffe://contextos/agents/support",
              "client_cert_sha256": digest(ssl.PEM_cert_to_DER_cert((tmp / "agent.pem").read_text())),
              "release": release, "measured_at": iso(now), "expires_at": iso(now + timedelta(minutes=5))}
    body["workload_attestation"] = issue(tmp, verifier, "workload-sign", claims)
    other = AsyncClient(base, KEY, tls_context=identity(tmp, "other"))
    try:
        await other.admit(body)
        raise AssertionError("a different certificate reused the proof")
    except ContextOSHTTPError as refused:
        assert refused.code == "workload_signature_invalid", refused
    run = agent.admit(body)
    try:
        await other.request("GET", "/v1/runs/run_workload")
        raise AssertionError("a different certificate gained access to the run")
    except ContextOSHTTPError as refused:
        assert refused.status == 404, refused
    watch(tmp, base, run, claims, verifier, evaluate, tower_seed)
    # The verifier now authorizes the second certificate explicitly.
    prior = run.workload_status()
    reference = tmp / "current.json"
    reference.write_text(json.dumps(prior))
    claims["client_cert_sha256"] = digest(ssl.PEM_cert_to_DER_cert((tmp / "other.pem").read_text()))
    measured = datetime.now(timezone.utc)
    claims.update(measured_at=iso(measured), expires_at=iso(measured + timedelta(minutes=5)))
    renewal = issue(tmp, verifier, "workload-sign", claims, "--renew-from", reference)
    receipt = await other.renew_workload(run.run_id, renewal, run.executor_generation)
    assert receipt["current"]["revision"] == 3 and receipt["authorization_sequence"]
    assert await other.renew_workload(run.run_id, renewal, run.executor_generation) == receipt
    try:
        run.status()
        raise AssertionError("the old certificate retained access")
    except ContextOSHTTPError as refused:
        assert refused.status == 404, refused
    successor = await other.attach(run.run_id, run.trace_id, run.principal_chain)
    assert await successor.workload_status() == receipt
    call = json.loads((EXAMPLE / "requests/tool_call.json").read_text())
    await successor.call_tool(call["capability_id"], call["args"], approval_mode="destructive",
                  idempotency_key="refund:ord_881", evidence_refs=[snapshot("ord_881")], tool_call_id="tc_measured")
    await successor.complete()
    print("Workload verified. A second certificate was refused until the verifier signed a renewal.")
    print("Certificate rotated. The old client lost access and the successor completed one simulated refund.")


def main(tmp, services, provider):
    certificates(tmp)
    evaluator = signer("evaluation-sign", "quality", "CONTEXTOS_EVALUATION_SEED")
    verifier = signer("workload-sign", "platform", "CONTEXTOS_WORKLOAD_SEED")
    tower_seed = secrets.token_hex(32)
    journal_key = ctx("pack-sign", "--public-key", "--kid", "demo", "--seed-env", "TOWER_JOURNAL_SEED",
                      env={**os.environ, "TOWER_JOURNAL_SEED": tower_seed})[1]["public_key"]
    admin_key = secrets.token_hex(32)
    port, config = dev_config(services)
    config += f"""
[[api_keys]]
key_sha256 = "{digest(admin_key.encode())}"
tenant_id = "tenant_acme_prod"
principal_id = "svc_rollout"
scopes = ["config", "control"]
[server.tls]
cert_path = {json.dumps(str(tmp / "server.pem"))}
key_path = {json.dumps(str(tmp / "server.key"))}
client_ca_path = {json.dumps(str(tmp / "ca.pem"))}
[[guards.release_evaluations.rules]]
agents = ["*"]
suites = ["refunds"]
suite_versions = {{ refunds = "1" }}
require_agent_id_match = true
require_report = true
[[guards.release_evaluations.signers]]
tenant_id = "tenant_acme_prod"
evaluator = "svc_quality_judge"
suite_id = "refunds"
kid = "quality"
public_key = "{evaluator['public_key']}"
[guards.release_evaluations.workload]
audience = "demo"
max_age_seconds = 300
quarantine_reviewers = {{ tenant_acme_prod = ["svc_oncall"] }}
[[guards.release_evaluations.workload.verifiers]]
tenant_id = "tenant_acme_prod"
kid = "platform"
public_key = "{verifier['public_key']}"
[guards.release_evaluations.workload.tower_recovery.tenant_acme_prod]
source = "runtime"
max_age_seconds = 60
keys = {{ demo = "{journal_key}" }}
"""
    path = tmp / "runtime.toml"
    path.write_text(config)
    base = f"https://127.0.0.1:{port}"
    agent = Client(base, KEY, tls_context=identity(tmp, "agent"))
    with subprocess.Popen([str(BIN / "contextosd"), "--config", str(path)], cwd=ROOT,
                          env={**os.environ, "CONTEXTOS_AUDIT_SEED": secrets.token_hex(32), "RUST_LOG": "warn"}) as runtime:
        try:
            for _ in range(100):
                if runtime.poll() is not None:
                    raise RuntimeError("local runtime exited")
                try:
                    agent.check_server()
                    break
                except OSError:
                    time.sleep(0.05)
            else:
                raise RuntimeError("runtime did not start")
            assurance.activate(Client(base, admin_key, tls_context=identity(tmp, "other")))
            asyncio.run(exercise(tmp, base, agent, evaluator, verifier, tower_seed))
            return assurance.reconcile(tmp, agent, provider)
        finally:
            runtime.terminate()
            try:
                runtime.wait(timeout=5)
            except subprocess.TimeoutExpired:
                runtime.kill()


if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    parser.add_argument("--report", type=Path)
    options = parser.parse_args()
    if not __debug__:
        raise RuntimeError("the governance drill requires assertions")
    observations = []
    local = dev_services(observations.append)
    try:
        with tempfile.TemporaryDirectory(prefix="contextos-workload-") as directory:
            results = main(Path(directory), local, observations)
            if options.report:
                with options.report.open("x") as output:
                    json.dump(results, output, indent=2)
    finally:
        for service in local:
            service.shutdown()
            service.server_close()
