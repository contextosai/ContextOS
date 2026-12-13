"""Exercise the real OPA, Envoy and ContextOS processes against one local tool."""
import json
import os
import secrets
import socket
import subprocess
import sys
import tempfile
import time
from contextlib import ExitStack
from pathlib import Path
from urllib.error import HTTPError, URLError
from urllib.request import Request, urlopen

from filters import configuration

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE.parents[1] / "examples/evaluation-loop"))
from pilot import BIN, EXAMPLE, KEY, ROOT, Client, dev_config, dev_services, run_body  # noqa: E402

OPA = "openpolicyagent/opa:1.23.0-envoy@sha256:b6eb5f80d5328728838cda58083b72a144fe8782ca6d6b7d55d7436987a53a9b"
ENVOY = "envoyproxy/envoy:v1.40.2@sha256:8de97e654644827d62afdbf7e1d3dc9fee01a8690d410dd1c63a30dc6b6cecbb"


def free_port():
    with socket.socket() as listener:
        listener.bind(("127.0.0.1", 0))
        return listener.getsockname()[1]


def docker(*args):
    return subprocess.check_output(["docker", *args], text=True, timeout=120).strip()


def sidecar(stack, network, files, *args):
    mounts = [arg for path in files for arg in ("-v", f"{path}:/config/{path.name}:ro")]
    identifier = docker("run", "--rm", "-d", "--cap-drop=ALL", "--security-opt=no-new-privileges",
                        *network, *mounts, *args)
    stack.callback(subprocess.run, ["docker", "stop", "-t", "1", identifier], capture_output=True, timeout=15)
    return identifier


def wait(url):
    for _ in range(100):
        try:
            with urlopen(url, timeout=1) as response:
                if response.status == 200:
                    return
        except HTTPError as e:
            if e.code == 404:
                return
        except (URLError, OSError):
            pass
        time.sleep(0.1)
    raise RuntimeError("local service did not start")


def proxy(stack, tmp, runtime_port):
    # The local development gateway never binds an external interface.
    host_network = sys.platform.startswith("linux")
    port, opa_port = free_port(), free_port()
    net = ["--network", "host"] if host_network else ["-p", f"127.0.0.1:{port}:{port}"]
    opa_config = tmp / "opa.json"
    opa_config.write_text(json.dumps({"plugins": {"envoy_ext_authz_grpc": {
        "addr": f"127.0.0.1:{opa_port}", "path": "contextos/edge/allow"}}}))
    limits = tmp / "limits.json"
    limits.write_text(json.dumps({"approved_limits": {"run_demo_1": 120000, "run_large": 420000}}))
    opa = sidecar(stack, net, [HERE / "access.rego", opa_config, limits], OPA, "run", "--disable-telemetry", "--server", "--addr=127.0.0.1:0",
                  "--config-file=/config/opa.json", "/config/access.rego", "/config/limits.json")
    if not host_network:
        net = ["--network", "container:" + opa]
    address = "127.0.0.1" if host_network else "host.docker.internal"
    listener = "127.0.0.1" if host_network else "0.0.0.0"
    path = tmp / "envoy.json"
    path.write_text(json.dumps(configuration(address, runtime_port, listener, port, opa_port)))
    envoy = sidecar(stack, net + ["--entrypoint", "/usr/local/bin/envoy"], [path],
                    ENVOY, "-c", "/config/envoy.json", "--concurrency", "1", "-l", "warning")
    base = f"http://127.0.0.1:{port}"
    try:
        wait(base + "/probe")
    except RuntimeError:
        for container in (opa, envoy):
            subprocess.run(["docker", "logs", "--tail", "6", container], check=False)
        raise
    return base


def check(base, run, envelope, expected):
    envelope = dict(envelope, run_id=run.run_id)
    path = f"/v1/runs/{run.run_id}/tool-calls"
    request = Request(base + path, data=json.dumps(envelope).encode(), headers={
        "Authorization": "Bearer " + KEY, "Content-Type": "application/json",
        "ContextOS-Run-Id": run.run_id, "ContextOS-Executor-Generation": str(run.executor_generation)})
    try:
        with urlopen(request, timeout=15) as response:
            code = response.status
    except HTTPError as error:
        code = error.code
    if code != expected:
        raise RuntimeError(f"expected HTTP {expected}, received {code}")


def main():
    with tempfile.TemporaryDirectory() as directory, ExitStack() as stack:
        tmp = Path(directory)
        calls = []
        services = dev_services(calls.append)
        for server in services:
            stack.callback(server.server_close)
            stack.callback(server.shutdown)
        port, config = dev_config(services)
        path = tmp / "runtime.toml"
        path.write_text(config)
        runtime = subprocess.Popen([str(BIN / "contextosd"), "--config", str(path)], cwd=ROOT,
                                   env={**os.environ, "CONTEXTOS_AUDIT_SEED": secrets.token_hex(32), "RUST_LOG": "warn"})
        stack.callback(runtime.wait, timeout=8)
        stack.callback(runtime.terminate)
        base = f"http://127.0.0.1:{port}"
        wait(base + "/readyz")
        agent = Client(base, KEY)
        small = agent.admit(run_body("run_demo_1", "ord_881"))
        large = run_body("run_large", "ord_881")
        large["request"]["input"]["context"]["refund_amount"] = 4200
        large["request"]["input"]["message"] = "Refund order ord_881 for INR 4200."
        reviewed = agent.admit(large)
        edge = proxy(stack, tmp, port)
        call = json.loads((EXAMPLE / "requests/tool_call.json").read_text())

        def checks():
            rows = agent.request("GET", "/v1/audit/entries")["entries"]
            return sum(e["kind"] == "tool_call_check" for e in rows)

        check(edge, reviewed, dict(call, args=dict(call["args"], amount_minor=510000)), 403)
        check(edge, small, dict(call, args=dict(call["args"], amount_minor=420000)), 403)
        assert checks() == 0 and not calls, "OPA denial reached the next filter"
        check(edge, reviewed, dict(call, args=dict(call["args"], amount_minor=420000)), 403)
        assert checks() == 1 and not calls, "ContextOS approval was skipped"
        check(edge, small, call, 200)
        assert checks() == 2 and len(calls) == 1, "the proxy must route through governed dispatch"
        print("OPA denied two requests, ContextOS withheld a second, and one governed refund reached the provider.")


if __name__ == "__main__":
    if not __debug__:
        raise RuntimeError("this integration test requires assertions")
    main()
