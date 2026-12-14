"""A coding-agent endpoint in Tower's fleet, with the real `towerd` and `ctx`.

An operator issues an enrollment token; the device enrolls with its own key and
reports its coverage; the operator assigns a signed policy bundle; the device's next
report installs it and the one after acknowledges it; a suspended bundle then reaches
the hook, which denies the agent's next command. Everything runs on localhost in a
scratch directory, with the development keys published in examples/tower/towerd.toml.
"""

import json
import os
import shutil
import socket
import subprocess
import sys
import tempfile
import time
import urllib.request
from pathlib import Path

BIN = Path(os.environ["CONTEXTOS_BIN"])
CISO = "dev-ciso-0123456789abcdef0123456789abcde"
ONCALL = "dev-oncall-0123456789abcdef0123456789abc"
SEED = "33" * 32  # development signing seed only

CONFIG = """
[server]
listen = "127.0.0.1:{port}"
development = true
[journal]
signing_seed_env = "TOWER_JOURNAL_SEED"
key_id = "dev-tower-journal"
[endpoints]
policy_keys = [{{ kid = "platform-1", public_key = "{public_key}" }}]
[[api_keys]]
key_sha256 = "sha256:2223e986da99346c989762a8f41411b826d6bd3e300809eb15384da0fa68ddde"
principal_id = "ciso"
roles = ["viewer"]
[[api_keys]]
key_sha256 = "sha256:16d0923063f0c1bdfe300ef9e5ffacf253134f8ac6743d0285d1fa2fe3e56282"
principal_id = "oncall"
roles = ["operator"]
"""


def free_port() -> int:
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


def api(base: str, method: str, path: str, key: str, body=None):
    data = None if body is None else json.dumps(body).encode()
    req = urllib.request.Request(f"{base}{path}", data=data, method=method,
                                 headers={"authorization": f"Bearer {key}", "content-type": "application/json"})
    with urllib.request.urlopen(req, timeout=10) as r:
        return json.loads(r.read())


def run(base_dir: Path):
    home = base_dir / "home"
    state = home / ".contextos" / "endpoint"
    repo = home / "src" / "shop"
    (repo / ".git").mkdir(parents=True)
    state.mkdir(parents=True)
    env = dict(os.environ, HOME=str(home), CONTEXTOS_ENDPOINT_HOME=str(state), CONTEXTOS_POLICY_SEED=SEED,
               TOWER_JOURNAL_SEED="22" * 32, PATH="/usr/bin:/bin")

    def ctx(*args, extra=None):
        out = subprocess.run([str(BIN / "ctx"), "endpoint", *args], capture_output=True, text=True,
                             env={**env, **(extra or {})})
        if out.returncode != 0:
            raise SystemExit(f"ctx endpoint {' '.join(args)} failed: {out.stdout}{out.stderr}")
        return json.loads(out.stdout)

    public_key = ctx("policy", "key", "--kid", "platform-1")["public_key"]
    port = free_port()
    config = base_dir / "towerd.toml"
    config.write_text(CONFIG.format(port=port, public_key=public_key))
    log = open(base_dir / "towerd.log", "w")
    tower = subprocess.Popen([str(BIN / "towerd"), "--config", str(config)], stdout=log, stderr=log, env=env)
    base = f"http://127.0.0.1:{port}"
    try:
        for _ in range(100):
            try:
                urllib.request.urlopen(f"{base}/healthz", timeout=1)
                break
            except OSError:
                time.sleep(0.1)
        rows = []

        token = api(base, "POST", "/api/endpoints/enrollments", ONCALL, {"note": "platform laptops"})["token"]
        enrolled = ctx("enroll", "--tower", base, extra={"CONTEXTOS_ENROLLMENT_TOKEN": token})
        rows.append(("enroll with a single-use token", enrolled["enrolled"] and enrolled["applied"]["trust_adopted"]))
        first = ctx("report")
        rows.append(("report: no hooks yet, not installed",
                     first["reported"]["integrations"][0]["status"] == "not_installed"))
        ctx("install", "claude-code")
        ctx("report")
        fleet = api(base, "GET", "/api/endpoints", CISO)
        rows.append(("tower lists the device as partially protected (user-scope hooks, no probe)",
                     fleet["devices"][0]["coverage"] == "partially_protected"))

        policy = base_dir / "policy.toml"
        policy.write_text('id = "developers-2026-12"\n[fleet]\nrepair_hooks = true\n')
        bundle = ctx("policy", "sign", str(policy), "--issuer", "platform", "--kid", "platform-1")
        api(base, "PUT", "/api/endpoints/policy", ONCALL, bundle)
        fleet = api(base, "GET", "/api/endpoints", CISO)
        rows.append(("assigned bundle not yet acknowledged", fleet["devices"][0]["policy"]["acknowledged"] is False))
        installed = ctx("report")["applied"]["policy"]
        rows.append(("next report installs the verified bundle", installed.get("installed") is True))
        ctx("report")
        fleet = api(base, "GET", "/api/endpoints", CISO)
        rows.append(("the report after acknowledges it", fleet["devices"][0]["policy"]["acknowledged"] is True))

        suspended = ctx("policy", "sign", str(policy), "--issuer", "platform", "--kid", "platform-1", "--suspend")
        api(base, "PUT", "/api/endpoints/policy", ONCALL, suspended)
        ctx("report")
        check = ctx("check", "--command", "git push origin fix/checkout", "--cwd", str(repo))
        rows.append(("suspension reaches the hook: push denied", check["verdict"] == "deny"
                     and any(r["code"] == "fleet_suspended" for r in check["decision"]["reasons"])))
        read = ctx("check", "--tool", "Read", "--input", json.dumps({"file_path": str(repo / "README.md")}),
                   "--cwd", str(repo))
        rows.append(("reads still allowed while suspended", read["verdict"] == "allow"))

        hook_event = {"session_id": "fleet-session", "hook_event_name": "PreToolUse", "tool_name": "Bash",
                      "tool_input": {"command": "git push origin fix/checkout"}, "cwd": str(repo),
                      "tool_use_id": "toolu_fleet_1"}
        subprocess.run([str(BIN / "ctx"), "endpoint", "hook", "claude-code"], input=json.dumps(hook_event),
                       capture_output=True, text=True, env=env, check=False)
        ctx("install", "codex")
        ctx("install", "cursor")
        codex_event = {"session_id": "codex-session", "hook_event_name": "PreToolUse", "tool_name": "Bash",
                       "tool_input": {"command": "git push origin fix/checkout"}, "cwd": str(repo),
                       "tool_use_id": "call_fleet_1", "turn_id": "turn_1", "model": "example"}
        out = subprocess.run([str(BIN / "ctx"), "endpoint", "hook", "codex"], input=json.dumps(codex_event),
                             capture_output=True, text=True, env=env, check=False)
        rows.append(("codex hook: push denied in its own answer format",
                     json.loads(out.stdout or "{}").get("hookSpecificOutput", {}).get("permissionDecision") == "deny"))
        cursor_event = {"conversation_id": "cursor-conv", "hook_event_name": "beforeShellExecution",
                        "command": "git push origin fix/checkout", "cwd": str(repo), "workspace_roots": [str(repo)]}
        out = subprocess.run([str(BIN / "ctx"), "endpoint", "hook", "cursor"], input=json.dumps(cursor_event),
                             capture_output=True, text=True, env=env, check=False)
        rows.append(("cursor hook: push denied with exit status 2",
                     out.returncode == 2 and json.loads(out.stdout or "{}").get("permission") == "deny"))
        agents = {i["agent"]: i["status"] for i in ctx("status", "--cwd", str(repo))["integrations"]}
        rows.append(("status reports codex and cursor as partially protected (their hooks fail open)",
                     agents.get("codex") == "partially_protected" and agents.get("cursor") == "partially_protected"))
        sent = ctx("report")["activity"]
        rows.append(("the report sends the session's activity", sent.get("accepted", 0) >= 1 and "error" not in sent))
        blocked = api(base, "GET", "/api/endpoints/activity?status=blocked", CISO)["events"]
        rows.append(("tower lists the blocked push in the activity stream",
                     any(e["tool"] == "Bash" and e["status"] == "blocked" for e in blocked)))
        rows.append(("activity names each agent",
                     {"claude-code", "codex", "cursor"} <= {e["agent"] for e in blocked}))
        usage = api(base, "GET", "/api/endpoints/usage?days=1", CISO)
        rows.append(("usage counts the tool call", usage["totals"].get("tool_calls", 0) >= 1))
        rows.append(("a later report sends nothing new", ctx("report")["activity"].get("sent") == 0))

        events = api(base, "GET", "/api/endpoints/events", CISO)["events"]
        rows.append(("tower records each applied configuration",
                     sum(e["event"] == "configuration_applied" for e in events) >= 2))
        (home / ".cursor" / "hooks.json").unlink()
        repairs = ctx("report")["reported"]["repairs"]
        rows.append(("deleted cursor hooks are reinstalled by the next report",
                     [r["agent"] for r in repairs] == ["cursor"] and (home / ".cursor" / "hooks.json").exists()))
        device_id = enrolled["device_id"]
        events = api(base, "GET", f"/api/endpoints/events?device={device_id}", CISO)["events"]
        rows.append(("tower records the drift and the repair",
                     [e["event"] for e in events[:2]] == ["repair_succeeded", "drift_detected"]
                     and events[1]["detected_by"] == "endpoint"))

        journal = api(base, "GET", "/api/journal?limit=200", CISO)
        kinds = {e["kind"] for e in journal["entries"]}
        rows.append(("enrollment, assignment and acknowledgement journaled",
                     {"endpoint_enrolled", "endpoint_policy_assigned", "endpoint_state_changed"} <= kinds))
        return rows
    finally:
        tower.terminate()
        tower.wait()
        log.close()


def main():
    base_dir = Path(tempfile.mkdtemp(prefix="contextos-endpoint-fleet-"))
    try:
        rows = run(base_dir)
    finally:
        shutil.rmtree(base_dir, ignore_errors=True)
    failed = [name for name, ok in rows if not ok]
    for name, ok in rows:
        print(f"{'ok ' if ok else 'FAIL'} fleet: {name}")
    if failed:
        sys.exit(1)
    print("endpoint fleet passed\n")


if __name__ == "__main__":
    main()
