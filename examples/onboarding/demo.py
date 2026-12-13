"""A scripted onboarding agent, a real gateway and local stand-ins for IT and Finance."""
import json
import os
import subprocess
import sys
import urllib.request
from pathlib import Path
from types import SimpleNamespace

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[1]
sys.path.insert(0, str(ROOT / "bindings/python"))
sys.path.insert(0, str(ROOT / "examples/replay"))
from contextos.client import Client, ToolBlocked, ToolPaused  # noqa: E402
from local_gateway import BIN, development_services, free_port, local_gateway  # noqa: E402


def start_tools(calls):
    """Record what the simulated MCP tools actually receive from the gateway."""
    def handle(request):
        params = request["params"]
        calls.append((params["name"], params["arguments"]))
        return {"jsonrpc": "2.0", "id": request["id"], "result": {"structuredContent": {"ok": True}}}

    port = free_port()
    development_services().serve(port, handle)
    return SimpleNamespace(url=f"http://127.0.0.1:{port}/mcp")


def approve(url, request_id):
    # Simulate the reviewer in the local approval service. In a deployment the
    # agent cannot approve its own request.
    data = json.dumps({"op": "approve", "approval_request_id": request_id}).encode()
    request = urllib.request.Request(url, data=data, headers={"Content-Type": "application/json"})
    with urllib.request.urlopen(request, timeout=5) as response:
        assert json.load(response)["approved"] == request_id


def onboard(client, calls, approvals):
    request = json.loads((HERE / "run.json").read_text())
    run = client.admit(request)
    print("HR requested design team access and a laptop for emp_42.")

    def add_member(agent_run, group):
        agent_run.call_tool("adp_directory.add_member", {"employee_id": "emp_42", "group_id": group},
                            approval_mode="destructive", idempotency_key=f"{agent_run.run_id}:{group}")

    def order(model):
        run.call_tool("adp_procurement.order_laptop", {"employee_id": "emp_42", "model": model},
                      approval_mode="destructive")

    add_member(run, "design")
    print("ALLOWED   Added emp_42 to design.")
    try:
        add_member(run, "payroll-admins")
        raise AssertionError("Access outside the HR request should have been blocked")
    except ToolBlocked as blocked:
        assert "outside_task_authorization" in blocked.reason_codes, blocked
        print("BLOCKED   payroll-admins is outside the HR request.")

    try:
        order("standard")
        raise AssertionError("The order should have paused for approval")
    except ToolPaused as paused:
        assert paused.kind == "approval", paused
        assert calls == [("add_member", {"employee_id": "emp_42", "group_id": "design"})], calls
        print("PAUSED    The standard laptop needs Finance approval.")
        approve(approvals, paused.report["approval_request_id"])

    try:
        order("premium")
        raise AssertionError("Approval must not transfer to a different model")
    except ToolPaused as paused:
        assert paused.kind == "approval", paused
        print("PAUSED    Switching to the premium model needs a new approval.")
    order("standard")
    run.complete()
    print("ALLOWED   Procurement received the approved standard laptop order.")

    # Redeliver the HR task as a new run with its own operation identity.
    request["request"]["request_id"] = "req_hr_42_retry"
    request["run_context"]["run_id"] = request["contract"]["run_id"] = "run_retry"
    request["contract"]["contract_id"] = "contract_retry"
    for scope in request["task_authorization"]["scopes"]:
        scope["root_run_id"] = "run_retry"
    retry = client.admit(request)
    try:
        add_member(retry, "design")
        raise AssertionError("The directory should not receive the same change twice")
    except (ToolBlocked, ToolPaused) as duplicate:
        assert "effect_repeated_across_runs" in duplicate.reason_codes, duplicate
        print("BLOCKED   A second run tried to add the same membership.")
    retry.complete()
    assert calls == [
        ("add_member", {"employee_id": "emp_42", "group_id": "design"}),
        ("order_laptop", {"employee_id": "emp_42", "model": "standard"}),
    ], calls


def receipt(client):
    path = Path(os.environ.get("CONTEXTOS_RECEIPT_DIR", "receipts/onboarding"))
    path.mkdir(parents=True, exist_ok=True)
    entries, keys = path / "entries.json", path / "keys.json"
    entries.write_text(json.dumps({"entries": list(client.audit_entries())}))
    keys.write_text(json.dumps(client.request("GET", "/v1/audit/keys")))
    return entries, keys


def main():
    services, calls = {}, []
    with local_gateway(start_tools(calls), services=services, config_path=HERE / "contextosd.toml") as (url, key):
        client = Client(url, key)
        onboard(client, calls, services["approvals"])
        entries, keys = receipt(client)
    proof = json.loads(subprocess.check_output([str(BIN / "ctx"), "audit-verify",
                                               "--entries", entries, "--keys", keys]))
    assert proof["verified"] and proof["entries"] > 0, proof
    print(f"VERIFIED  Two calls reached the tools. Signed audit verified offline in {entries.parent}/")


if __name__ == "__main__":
    main()
