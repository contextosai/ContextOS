"""End to end: Tower as a real runtime's authority, constraints and approval services,
so the gateway vouches for nothing itself. Tower grants the support agent what its
rule covers and attests the controls it enforces: a refund waits for the finance
lead's approval in Tower and then goes through. A refund above the rule's ceiling is refused
with Tower's reason, an operator revokes the refund grant and the next refund under it
is refused (grant_revoked), and Tower's journal records each grant, refusal and
revocation.

Run from the repo root: python3 examples/tower/authority_e2e.py
"""

import json
import os
import subprocess
import sys
import tempfile
import time
import types
import urllib.request
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "bindings/python"))
sys.path.insert(0, str(ROOT / "examples/replay"))
sys.path.insert(0, str(ROOT / "examples/tower"))
from contextos.client import Client  # noqa: E402
from contextos.errors import ToolBlocked, ToolPaused  # noqa: E402
from local_gateway import BIN, development_services, free_port, local_gateway  # noqa: E402
from approvals_e2e import call, sha  # noqa: E402

RUNTIME_KEY = "dev-runtime-authority-0123456789abcdef01"  # the runtime's key for Tower
ANA = "dev-ana-0123456789abcdef0123456789abcdef"          # the finance lead
ONCALL = "dev-oncall-0123456789abcdef0123456789abc"       # an operator
CONTROLS = ["identity.authenticated", "authority.scoped", "policy.fail_visible", "context.integrity",
            "audit.correlated", "effects.reconciled", "approval.bound", "network.mediated", "data.flow_policy"]

TOWER = """
[server]
listen = "127.0.0.1:{port}"
development = true
[journal]
signing_seed_env = "TOWER_JOURNAL_SEED"
key_id = "dev-tower-journal"
[[api_keys]]
key_sha256 = "{ana}"
principal_id = "fin_lead_ana"
roles = ["viewer"]
[[api_keys]]
key_sha256 = "{oncall}"
principal_id = "oncall"
roles = ["viewer", "operator"]

# Tower's own principals vouch for every fact; the gateway (contextosd) only for the
# run links of delegated runs, which it creates.
[authority_service]
trust_domain = "contextos.dev"
issuer = "svc_tower_authority"
observer = "svc_tower_authority"
trusted_observers = [{observers}]
[[authority_service.gateways]]
source = "acme-support-eu"
key_sha256 = "{runtime}"
[[authority_service.rules]]
id = "support-refunds"
principals = ["agt_support"]
purposes = ["support.refund"]
capabilities = ["adp_payments.issue_refund"]
resources = ["ord_*"]
destinations = ["cus_*"]
classifications = ["CONFIDENTIAL"]
amount_ceilings = [{{ minor_units = 200000, currency = "INR" }}]

[constraints_service]
trust_domain = "contextos.dev"
observer = "svc_tower_controls"
[[constraints_service.gateways]]
source = "acme-support-eu"
key_sha256 = "{runtime}"
{controls}

[approval_service]
trust_domain = "contextos.dev"
observer = "svc_tower_approvals"
trusted_observers = [{observers}]
[[approval_service.gateways]]
source = "acme-support-eu"
key_sha256 = "{runtime}"
[[approval_service.routes]]
id = "refunds"
capabilities = ["adp_payments.*"]
role = "finance_lead"
tiers = [{{ approvers = ["fin_lead_ana"] }}]
"""


def tower_config(port: int) -> str:
    observers = ", ".join(
        f'{{ principal_id = "{p}", principal_type = "workload", trust_domain = "contextos.dev" }}'
        for p in ("svc_tower_authority", "svc_tower_controls", "svc_tower_approvals", "contextosd"))
    controls = "\n".join(
        f'[[constraints_service.controls]]\ncontrol_id = "{c}"\ncontrol_version = "1"' for c in CONTROLS)
    return TOWER.format(port=port, ana=sha(ANA), oncall=sha(ONCALL), runtime=sha(RUNTIME_KEY),
                        observers=observers, controls=controls)


def start_tower(tmp: Path):
    port = free_port()
    config = tmp / "towerd.toml"
    config.write_text(tower_config(port))
    log = (tmp / "towerd.log").open("w")
    process = subprocess.Popen([str(BIN / "towerd"), "--config", str(config)], cwd=ROOT, stdout=log, stderr=log,
                               env={**os.environ, "TOWER_JOURNAL_SEED": "22" * 32, "RUST_LOG": "warn"})
    base = f"http://127.0.0.1:{port}"
    for _ in range(100):
        if process.poll() is not None:
            raise SystemExit((tmp / "towerd.log").read_text())
        try:
            urllib.request.urlopen(base + "/healthz", timeout=1)
            return base, process
        except OSError:
            time.sleep(0.1)
    raise SystemExit("towerd did not start")


def main():
    dev = development_services()
    payments_port = free_port()
    dev.serve(payments_port, dev.payments)
    tools = types.SimpleNamespace(url=f"http://127.0.0.1:{payments_port}/mcp")
    os.environ["TOWER_RUNTIME_KEY"] = RUNTIME_KEY
    with tempfile.TemporaryDirectory(prefix="contextos-tower-authority-") as tmp:
        tower, process = start_tower(Path(tmp))
        try:
            run_e2e(tower, tools)
        finally:
            process.terminate()
            process.wait()


def run_e2e(tower, tools):
    providers = {name: (f"{tower}/{name}-service/v1", "TOWER_RUNTIME_KEY")
                 for name in ("authority", "constraints", "approval")}
    providers["approvals"] = providers.pop("approval")
    with local_gateway(tools, providers=providers) as (base, key):
        run_body = json.loads((ROOT / "examples/support-refund/requests/run.json").read_text())
        run_body["request"]["input"]["context"]["refund_amount"] = 4200
        run = Client(base, key).admit(run_body)
        evidence = ["kg:order:ord_881#snapshot_kg_2026_05_03_T0930"]

        def refund(suffix, amount):
            args = {"order_id": "ord_881", "customer_id": "cus_77", "amount_minor": amount}
            return run.call_tool("adp_payments.issue_refund", args, approval_mode="destructive",
                                 idempotency_key=f"refund:ord_881:{suffix}", evidence_refs=evidence,
                                 tool_call_id=f"tc_{suffix}")

        try:
            refund("a", 120000)
            raise SystemExit("expected the refund to wait for approval")
        except ToolPaused as paused:
            assert paused.kind == "approval", paused
        status, queue = call(tower, "GET", "/api/approval-requests", ANA)
        [request] = queue["requests"]
        status, body = call(tower, "POST", f"/api/approval-requests/{request['id']}/decide", ANA,
                            {"decision": "approved", "reason": "order verified"})
        assert status == 200, body
        refund("a", 120000)
        print("Tower granted the refund, the finance lead approved it, and it went through")

        try:
            refund("b", 250000)
            raise SystemExit("expected a refund above the ceiling to be refused")
        except ToolBlocked as blocked:
            assert "authority_unavailable" in blocked.reason_codes, blocked.reason_codes
        print("a refund above the rule's ceiling was refused by Tower")

        status, grants = call(tower, "GET", "/api/authority-grants?status=active", ONCALL)
        assert status == 200, grants
        [grant] = [g for g in grants["grants"] if g["capability"] == "adp_payments.issue_refund"]
        assert grant["subject"] == "agt_support" and grant["rule"] == "support-refunds", grant
        status, body = call(tower, "POST", f"/api/authority-grants/{grant['id']}/revoke", ONCALL,
                            {"reason": "refunds paused pending an audit"})
        assert status == 200, body
        try:
            refund("c", 1000)
            raise SystemExit("expected a refund under the revoked grant to be refused")
        except ToolBlocked as blocked:
            assert "grant_revoked" in blocked.reason_codes, blocked.reason_codes
        print("the operator revoked the refund grant in Tower: the next refund was refused (grant_revoked)")

        status, journal = call(tower, "GET", "/api/journal", ONCALL)
        kinds = [e["kind"] for e in journal["entries"]]
        for kind in ("authority_granted", "authority_refused", "authority_grant_revoked", "approval_decided"):
            assert kind in kinds, kinds
        verify = json.loads(urllib.request.urlopen(urllib.request.Request(
            base + "/v1/audit/verify", headers={"authorization": f"Bearer {key}"})).read())
        assert verify["verified"] is True, verify
        print("tower authority works end to end")


if __name__ == "__main__":
    main()
