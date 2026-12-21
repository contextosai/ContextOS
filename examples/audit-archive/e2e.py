"""End to end: a real gateway archives its audit chain into signed segments in a
directory (`[audit_archive]`), `ctx audit-verify-archive` verifies a copy from the
genesis entry, and a copy with one changed byte, or with a segment removed, is refused.

Run from the repo root: ./examples/audit-archive/run.sh
"""

import json
import shutil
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
from contextos.client import Client  # noqa: E402
from local_gateway import BIN, development_services, free_port, local_gateway  # noqa: E402

TENANT = "tenant_acme_prod"


def get(base, key, path):
    request = urllib.request.Request(base + path, headers={"authorization": f"Bearer {key}"})
    with urllib.request.urlopen(request) as response:
        return json.loads(response.read())


def ctx_verify(archive: Path, keys: Path):
    return subprocess.run([str(BIN / "ctx"), "audit-verify-archive", "--dir", str(archive), "--keys", str(keys)],
                          capture_output=True, text=True)


def main():
    dev = development_services()
    payments = free_port()
    dev.serve(payments, dev.payments)
    tools = types.SimpleNamespace(url=f"http://127.0.0.1:{payments}/mcp")
    with tempfile.TemporaryDirectory(prefix="contextos-archive-") as tmp:
        tmp = Path(tmp)
        extra = f"""
[audit_archive]
destination = "directory"
directory = "{tmp / 'archive'}"
prefix = "audit/"
segment_entries = 10
interval_ms = 1000
"""
        with local_gateway(tools, extra=extra) as (base, key):
            client = Client(base, key)
            template = (ROOT / "examples/support-refund/requests/run.json").read_text()
            for i in range(12):
                client.admit(json.loads(template.replace("run_demo_1", f"run_archive_{i}")
                                        .replace("req_9f3a12", f"req_archive_{i}")))
            head = get(base, key, "/v1/audit/archive")["head"]
            assert head >= 20, head
            deadline = time.time() + 30
            while time.time() < deadline:
                status = get(base, key, "/v1/audit/archive")
                if status["segments"] >= 2:
                    break
                time.sleep(0.5)
            else:
                raise SystemExit(f"the archive did not catch up: {status}")
            print(f"{status['segments']} segments sealed, entries 1..{status['archived_through']} of {head}")
            keys = tmp / "keys.json"
            keys.write_text(json.dumps(get(base, key, "/v1/audit/keys")))

        archive = tmp / "archive" / "audit"
        out = ctx_verify(archive, keys)
        assert out.returncode == 0, out.stdout + out.stderr
        report = json.loads(out.stdout)
        [tenant] = report["tenants"]
        assert tenant["tenant_id"] == TENANT and tenant["last_sequence"] == status["archived_through"], report
        print("ctx audit-verify-archive: verified from genesis,", tenant["entries"], "entries")

        # One changed byte in a copy.
        changed = tmp / "changed"
        shutil.copytree(archive, changed)
        segment = sorted((changed / TENANT).glob("*.jsonl"))[0]
        segment.write_text(segment.read_text().replace('"sequence":2', '"sequence":3', 1))
        out = ctx_verify(changed, keys)
        assert out.returncode != 0 and "do not match" in out.stdout + out.stderr, out.stdout + out.stderr

        # A segment removed from a copy.
        removed = tmp / "removed"
        shutil.copytree(archive, removed)
        first = sorted((removed / TENANT).glob("*.manifest.json"))[0]
        first.unlink()
        out = ctx_verify(removed, keys)
        assert out.returncode != 0 and "does not follow" in out.stdout + out.stderr, out.stdout + out.stderr
        print("a changed byte and a missing segment are refused")
        print("audit archive works end to end")


if __name__ == "__main__":
    main()
