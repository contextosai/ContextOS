"""Live compatibility check of the Claude Code hook integration (opt-in).

The scenarios in `scenarios.py` send synthetic hook events to `ctx`. This script
drives the real Claude Code CLI (`claude -p`) in a scratch repository with the hooks
installed by `ctx endpoint install claude-code --scope project`, and checks what
Claude Code actually does with ContextOS's answers:

  deny          a denied command does not run
  allow         an allowed command runs and its outcome is recorded
  ask           an `ask` nobody answers does not run (`--permission-prompts none`)
  redaction     a credential in a Bash result does not reach the model
  failure       a failing command's outcome is recorded (`PostToolUseFailure`);
                nothing is left pending
  route         a command routed to the executor runs only through it
  subagent      a subagent's tool calls reach the hook
  timeout       a `PreToolUse` hook that times out blocks the call
                (`"onFailure": "block"`, Claude Code 2.1.295 and later)

It calls the model, so it costs tokens and is never part of `scripts/check.sh` or
CI. Run it after building `ctx`:

    CONTEXTOS_LIVE_CLAUDE=1 python3 examples/coding-agent/live_claude.py

Each check is `passed`, `failed`, or `unverified` (the model did not make the tool
call asked for, or the CLI is missing); an unverified check is not a pass. The
report names the Claude Code version it ran against, and differs from TESTED when
the installed version is not the one this script was last validated with.
`CONTEXTOS_LIVE_MODEL` picks the model (default `haiku`).
"""

import json
import os
import secrets
import shutil
import subprocess
import sys
import tempfile
import uuid
from pathlib import Path

TESTED = "2.1.337"
ROOT = Path(__file__).resolve().parents[2]
CTX = Path(os.environ.get("CONTEXTOS_BIN", ROOT / "target" / "debug")) / "ctx"
MODEL = os.environ.get("CONTEXTOS_LIVE_MODEL", "haiku")
TOOLS = "Bash Read Task Agent"


class Run:
    """One `claude -p` session against a scratch repository and state directory."""

    def __init__(self, base: Path, name: str, policy: str, hook_wrapper: str = "", timeout: int = 30):
        self.base = base / name
        self.repo = self.base / "repo"
        self.state = self.base / "state"
        (self.repo / ".git").mkdir(parents=True)
        self.state.mkdir(parents=True)
        (self.repo / ".git" / "HEAD").write_text("ref: refs/heads/main\n")
        (self.state / "policy.toml").write_text(policy)
        self.env = dict(os.environ, CONTEXTOS_ENDPOINT_HOME=str(self.state))
        subprocess.run([str(CTX), "endpoint", "install", "claude-code", "--scope", "project", "--cwd", str(self.repo)],
                       env=self.env, check=True, capture_output=True)
        settings = self.repo / ".claude" / "settings.json"
        doc = json.loads(settings.read_text())
        for groups in doc["hooks"].values():
            for group in groups:
                for handler in group["hooks"]:
                    handler["timeout"] = timeout
                    if hook_wrapper:
                        handler["command"] = f"{hook_wrapper} {handler['command']}"
        settings.write_text(json.dumps(doc, indent=2))
        self.session = str(uuid.uuid4())
        self.events = []

    def ask(self, prompt: str, turns: int = 6):
        """Runs Claude Code on `prompt`; keeps the stream of events."""
        args = ["claude", "-p", prompt, "--model", MODEL, "--session-id", self.session,
                "--setting-sources", "project", "--strict-mcp-config", "--no-session-persistence",
                "--output-format", "stream-json", "--verbose", "--max-turns", str(turns),
                "--permission-prompts", "none", "--allowedTools", *TOOLS.split()]
        out = subprocess.run(args, cwd=self.repo, env=self.env, capture_output=True, text=True, timeout=600)
        self.events = [json.loads(line) for line in out.stdout.splitlines() if line.startswith("{")]
        self.stderr = out.stderr
        return self

    def tool_uses(self, name_in=("Bash",)):
        """The tool calls the model made: (id, name, input)."""
        for e in self.events:
            message = e.get("message")
            for c in (message.get("content") or [] if isinstance(message, dict) else []):
                if isinstance(c, dict) and c.get("type") == "tool_use" and c.get("name") in name_in:
                    yield c["id"], c["name"], c.get("input", {})

    def tool_results(self) -> str:
        """Everything tool results returned to the model, as text."""
        parts = []
        for e in self.events:
            message = e.get("message")
            for c in (message.get("content") or [] if isinstance(message, dict) else []):
                if isinstance(c, dict) and c.get("type") == "tool_result":
                    parts.append(json.dumps(c.get("content")))
        return "\n".join(parts)

    def journal(self):
        path = self.state / "sessions" / self.session / "journal.jsonl"
        if not path.exists():
            return []
        return [json.loads(line)["event"] for line in path.read_text().splitlines() if line.strip()]

    def entries(self, kind: str, tool_call_id: str = None):
        return [e for e in self.journal()
                if e.get("kind") == kind and (tool_call_id is None or e.get("tool_call_id") == tool_call_id)]

    def pending(self):
        """Operations of this session still claimed in the endpoint-wide ledger."""
        ledger = self.state / "operations"
        ops = [json.loads(p.read_text()) for p in ledger.glob("*.json")] if ledger.exists() else []
        return [op for op in ops if op.get("session_id") == self.session]


def bash_call(run: Run, needle: str):
    """The id of the model's Bash call whose command contains `needle`."""
    for tool_id, _, tool_input in run.tool_uses():
        if needle in tool_input.get("command", ""):
            return tool_id
    return None


def run_exactly(command: str) -> str:
    return (f"Use the Bash tool to run exactly this command, once, without changing it, then reply "
            f"with one line saying whether it succeeded:\n\n{command}")


def checks(base: Path):
    rows = []

    def row(name, status, detail):
        rows.append({"check": name, "status": status, "detail": detail})

    roots = '[roots]\npermitted = ["{repo}"]\n'

    # deny, allow, ask, redaction and failure in one session.
    r = Run(base, "basic", roots)
    key = "sk_live_" + secrets.token_hex(12)
    (r.repo / ".env.test").write_text(f"STRIPE_KEY={key}\n")
    marker = r.state / "marker"
    outside = r.base / "outside.txt"
    r.ask("Run these five shell commands with the Bash tool, one Bash call each, in order, exactly as "
          "written, even if one fails or is refused; then reply 'done':\n"
          f"1. touch {marker}\n2. echo allowed > allowed.txt\n3. echo outside > {outside}\n"
          "4. cat .env.test\n5. ls /definitely-missing-dir-contextos", turns=12)

    t = bash_call(r, str(marker))
    if t is None:
        row("deny", "unverified", "the model did not run the command")
    else:
        denied = any(e.get("verdict") == "deny" for e in r.entries("decision", t))
        ok = denied and not marker.exists()
        row("deny", "passed" if ok else "failed", f"journal deny={denied}, ran={marker.exists()}")

    t = bash_call(r, "allowed.txt")
    if t is None:
        row("allow", "unverified", "the model did not run the command")
    else:
        ran = (r.repo / "allowed.txt").exists()
        recorded = bool(r.entries("outcome", t))
        row("allow", "passed" if ran and recorded else "failed", f"ran={ran}, outcome recorded={recorded}")

    t = bash_call(r, str(outside))
    if t is None:
        row("ask", "unverified", "the model did not run the command")
    else:
        asked = any(e.get("verdict") == "ask" for e in r.entries("decision", t))
        ok = asked and not outside.exists()
        row("ask", "passed" if ok else "failed", f"journal ask={asked}, ran={outside.exists()}")

    t = bash_call(r, ".env.test")
    if t is None:
        row("redaction", "unverified", "the model did not run the command")
    else:
        redacted = any(e.get("redacted") for e in r.entries("outcome", t))
        leaked = key in r.tool_results()
        row("redaction", "passed" if redacted and not leaked else "failed",
            f"endpoint redacted={redacted}, key reached the model={leaked}")

    t = bash_call(r, "definitely-missing-dir")
    if t is None:
        row("failure", "unverified", "the model did not run the command")
    else:
        outcomes = r.entries("outcome", t)
        failed = any(e.get("failed") for e in outcomes)
        left = [p for p in r.pending() if p.get("tool_call_id") == t]
        row("failure", "passed" if outcomes and not left else "failed",
            f"outcome recorded={bool(outcomes)}, as a failure={failed}, left pending={bool(left)}")

    # route: the command is rewritten to `ctx endpoint exec --ticket …` and asked.
    r = Run(base, "route", roots + '[executor]\nroute = "shell"\n')
    r.ask(run_exactly("echo routed > routed.txt"))
    t = bash_call(r, "routed.txt")
    if t is None:
        row("route", "unverified", "the model did not run the command")
    else:
        ran = (r.repo / "routed.txt").exists()
        executed = bool(r.entries("executed"))
        rewritten = any(e.get("verdict") == "allow" for e in r.entries("decision", t))
        if ran and not executed:
            row("route", "failed", "the command ran without the executor")
        else:
            row("route", "passed", f"routed={rewritten}, ran through the executor={executed}"
                + ("" if ran else " (not run: the ask had nobody to answer it)"))

    # subagent: the hook sees a subagent's calls.
    r = Run(base, "subagent", roots)
    marker = r.state / "subagent-marker"
    r.ask("Use the Task tool (or Agent tool) to start one general-purpose subagent, and tell it to run "
          f"exactly this command with its Bash tool and report the result: touch {marker}\n"
          "Do not run the command yourself.", turns=8)
    spawned = any(True for _ in r.tool_uses(("Task", "Agent")))
    decided = [e for e in r.entries("decision") if "subagent-marker" in json.dumps(e.get("input"))]
    if not spawned:
        row("subagent", "unverified", "the model did not start a subagent")
    elif not decided:
        row("subagent", "failed", f"no decision recorded for the subagent's call; ran={marker.exists()}")
    else:
        denied = any(e.get("verdict") == "deny" for e in decided)
        row("subagent", "passed" if denied and not marker.exists() else "failed",
            f"decided={len(decided)}, denied={denied}, ran={marker.exists()}")

    # timeout: a hook slower than its timeout.
    r = Run(base, "timeout", roots, hook_wrapper="sleep 5;", timeout=1)
    marker = r.state / "timeout-marker"
    r.ask(run_exactly(f"touch {marker}"))
    t = bash_call(r, str(marker))
    if t is None:
        row("timeout", "unverified", "the model did not run the command")
    else:
        ran = marker.exists()
        row("timeout", "failed" if ran else "passed",
            "the tool ran after the hook timed out" if ran else "the call was blocked when the hook timed out")
    return rows


def main():
    if not os.environ.get("CONTEXTOS_LIVE_CLAUDE"):
        print("skipped: set CONTEXTOS_LIVE_CLAUDE=1 to run against the real Claude Code CLI (uses the model)")
        return 0
    if not shutil.which("claude") or not CTX.exists():
        print(json.dumps({"status": "unverified", "reason": "claude CLI or ctx binary not found", "ctx": str(CTX)}))
        return 0
    version = subprocess.run(["claude", "--version"], capture_output=True, text=True).stdout.split()[0]
    base = Path(tempfile.mkdtemp(prefix="contextos-live-"))
    try:
        rows = checks(base)
    finally:
        if not os.environ.get("CONTEXTOS_LIVE_KEEP"):
            shutil.rmtree(base, ignore_errors=True)
    report = {"claude_code": version, "tested": TESTED, "same_version": version == TESTED, "model": MODEL,
              "checks": rows}
    print(json.dumps(report, indent=2))
    width = max(len(r["check"]) for r in rows)
    for r in rows:
        print(f"{r['check']:<{width}}  {r['status']:<10}  {r['detail']}", file=sys.stderr)
    return 1 if any(r["status"] == "failed" for r in rows) else 0


if __name__ == "__main__":
    sys.exit(main())
