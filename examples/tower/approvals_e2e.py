"""End to end: Tower as a real runtime's approval service. A high-value refund waits
for approval, Tower routes the request to the finance lead, who approves it in Tower,
and the retried call goes through. A second refund reaches the lead in Slack, who
denies it with the message's button (a click signed as Slack signs it), and the
gateway refuses it. A forged runtime key and the requester's own decision are
refused, and the runtime's audit chain verifies.

Run from the repo root: python3 examples/tower/approvals_e2e.py
"""

import hashlib
import hmac
import http.server
import json
import threading
import urllib.parse
import os
import subprocess
import sys
import tempfile
import time
import types
import urllib.error
import urllib.request
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "bindings/python"))
sys.path.insert(0, str(ROOT / "examples/replay"))
from contextos.client import Client  # noqa: E402
from contextos.errors import ToolBlocked, ToolPaused  # noqa: E402
from local_gateway import BIN, development_services, free_port, local_gateway  # noqa: E402

RUNTIME_KEY = "dev-runtime-approvals-0123456789abcdef01"  # the runtime's key for Tower
ANA = "dev-ana-0123456789abcdef0123456789abcdef"          # the finance lead
CISO = "dev-ciso-0123456789abcdef0123456789abcde"
SLACK_SIGNING = "dev-slack-signing-secret-0123456789"  # the Slack app's signing secret


def sha(key: str) -> str:
    return "sha256:" + hashlib.sha256(key.encode()).hexdigest()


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
key_sha256 = "{ciso}"
principal_id = "ciso"
roles = ["viewer", "risk"]
[approval_service]
trust_domain = "contextos.dev"
# The development authority service's observers (examples/support-refund/dev_services.py),
# which vouch for every other fact; Tower vouches as one of them.
observer = "dev_control_plane"
public_url = "http://127.0.0.1:{port}"
trusted_observers = [
  {{ principal_id = "dev_control_plane", principal_type = "workload", trust_domain = "contextos.dev" }},
  {{ principal_id = "contextosd", principal_type = "workload", trust_domain = "contextos.dev" }},
]
[[approval_service.gateways]]
source = "acme-support-eu"
key_sha256 = "{runtime}"
[[approval_service.routes]]
id = "refunds"
capabilities = ["adp_payments.*"]
role = "finance_lead"
tiers = [{{ approvers = ["fin_lead_ana"] }}]
notify = ["finance-slack"]
[[approval_service.people]]
principal = "fin_lead_ana"
slack_user = "U0ANA"
[[approval_service.channels]]
id = "finance-slack"
kind = "slack"
url_env = "FINANCE_SLACK_WEBHOOK"
signing_secret_env = "SLACK_SIGNING_SECRET"
team_id = "T0ACME"
"""


class Slack:
    """Stands in for Slack: keeps what Tower posts to the webhook and to reply URLs."""

    def __init__(self):
        self.posts = []
        slack = self

        class Handler(http.server.BaseHTTPRequestHandler):
            def do_POST(self):
                body = self.rfile.read(int(self.headers.get("content-length", 0)))
                slack.posts.append((self.path, json.loads(body or b"null")))
                self.send_response(200)
                self.end_headers()

            def log_message(self, *_):
                pass

        self.server = http.server.ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        self.url = f"http://127.0.0.1:{self.server.server_address[1]}"
        threading.Thread(target=self.server.serve_forever, daemon=True).start()

    def wait(self, path, match, seconds=20):
        deadline = time.time() + seconds
        while time.time() < deadline:
            for p, body in list(self.posts):
                if p == path and match(body):
                    return body
            time.sleep(0.2)
        raise SystemExit(f"nothing reached {path}: {self.posts}")


def slack_click(tower, slack, user, action, request_id):
    payload = {"type": "block_actions", "team": {"id": "T0ACME"}, "user": {"id": user},
               "response_url": slack.url + "/reply", "actions": [{"action_id": action, "value": request_id}]}
    body = urllib.parse.urlencode({"payload": json.dumps(payload)}).encode()
    ts = str(int(time.time()))
    signature = "v0=" + hmac.new(SLACK_SIGNING.encode(), f"v0:{ts}:".encode() + body, hashlib.sha256).hexdigest()
    request = urllib.request.Request(tower + "/approval-channels/slack/finance-slack", data=body, method="POST",
                                     headers={"x-slack-request-timestamp": ts, "x-slack-signature": signature,
                                              "content-type": "application/x-www-form-urlencoded"})
    with urllib.request.urlopen(request) as response:
        return response.status


def call(base, method, path, key, body=None):
    request = urllib.request.Request(base + path, method=method, data=json.dumps(body).encode() if body else None,
                                     headers={"authorization": f"Bearer {key}", "content-type": "application/json"})
    try:
        with urllib.request.urlopen(request) as response:
            return response.status, json.loads(response.read() or b"null")
    except urllib.error.HTTPError as e:
        return e.code, json.loads(e.read() or b"null")


def start_tower(tmp: Path, slack: Slack):
    port = free_port()
    config = tmp / "towerd.toml"
    config.write_text(TOWER.format(port=port, ana=sha(ANA), ciso=sha(CISO), runtime=sha(RUNTIME_KEY)))
    log = (tmp / "towerd.log").open("w")
    process = subprocess.Popen([str(BIN / "towerd"), "--config", str(config)], cwd=ROOT, stdout=log, stderr=log,
                               env={**os.environ, "TOWER_JOURNAL_SEED": "22" * 32, "RUST_LOG": "warn",
                                    "FINANCE_SLACK_WEBHOOK": slack.url + "/webhook",
                                    "SLACK_SIGNING_SECRET": SLACK_SIGNING})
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
    os.environ["TOWER_APPROVALS_TOKEN"] = RUNTIME_KEY
    with tempfile.TemporaryDirectory(prefix="contextos-tower-approvals-") as tmp:
        slack = Slack()
        tower, process = start_tower(Path(tmp), slack)
        try:
            run_e2e(tower, tools, slack)
        finally:
            process.terminate()
            process.wait()


def run_e2e(tower, tools, slack):
    forged = call(tower, "POST", "/approval-service/v1", "not-the-runtime", {"op": "lookup", "action_digest": "x"})
    assert forged[0] == 401, forged
    with local_gateway(tools, approvals=tower + "/approval-service/v1",
                       approvals_token_env="TOWER_APPROVALS_TOKEN") as (base, key):
        run_body = json.loads((ROOT / "examples/support-refund/requests/run.json").read_text())
        run_body["request"]["input"]["context"]["refund_amount"] = 4200
        run = Client(base, key).admit(run_body)
        args = {"order_id": "ord_881", "customer_id": "cus_77", "amount_minor": 120000}
        evidence = ["kg:order:ord_881#snapshot_kg_2026_05_03_T0930"]

        def refund(suffix):
            return run.call_tool("adp_payments.issue_refund", args, approval_mode="destructive",
                                 idempotency_key=f"refund:ord_881:{suffix}", evidence_refs=evidence,
                                 tool_call_id=f"tc_{suffix}")

        def pending():
            status, queue = call(tower, "GET", "/api/approval-requests", ANA)
            assert status == 200, queue
            return queue["requests"]

        try:
            refund("a")
            raise SystemExit("expected the refund to wait for approval")
        except ToolPaused as paused:
            assert paused.kind == "approval", paused
        [request] = pending()
        assert request["can_decide"] and request["arguments"]["amount_minor"] == 120000, request
        print("Tower routed the request to the finance lead:", request["id"])
        status, _ = call(tower, "POST", f"/api/approval-requests/{request['id']}/decide", CISO,
                         {"decision": "approved", "reason": "not mine to approve"})
        assert status == 403, "only the route's approvers decide"
        status, body = call(tower, "POST", f"/api/approval-requests/{request['id']}/decide", ANA,
                            {"decision": "approved", "reason": "order verified"})
        assert status == 200, body
        out = refund("a")
        print("approved in Tower, the refund went through:", json.dumps(out)[:100])

        args["amount_minor"] = 110000
        try:
            refund("b")
            raise SystemExit("expected the second refund to wait for approval")
        except ToolPaused:
            pass
        [second] = pending()
        message = slack.wait("/webhook", lambda m: any(
            e.get("value") == second["id"] for b in m["blocks"] for e in b.get("elements", [])))
        assert "<@U0ANA>" in json.dumps(message) and "ord_881" not in json.dumps(message), message
        print("the request reached the finance lead in Slack, with Approve and Deny buttons")
        assert slack_click(tower, slack, "U0ANA", "deny", second["id"]) == 200
        reply = slack.wait("/reply", lambda m: m.get("replace_original") is True)
        assert reply["text"].startswith("*Denied*"), reply
        try:
            refund("b")
            raise SystemExit("expected the denied refund to be refused")
        except ToolBlocked as blocked:
            assert "approval_denied" in blocked.reason_codes, blocked.reason_codes
        print("denied in Slack: refused with approval_denied")

        status, journal = call(tower, "GET", "/api/journal", CISO)
        kinds = [e["kind"] for e in journal["entries"]]
        decisions = [k for k in kinds if k in ("approval_requested", "approval_decided")]
        assert decisions == ["approval_requested", "approval_decided"] * 2, kinds
        assert "approval_notified" in kinds, kinds
        verify = json.loads(urllib.request.urlopen(urllib.request.Request(
            base + "/v1/audit/verify", headers={"authorization": f"Bearer {key}"})).read())
        assert verify["verified"] is True, verify
        print("tower approvals work end to end")


if __name__ == "__main__":
    main()
