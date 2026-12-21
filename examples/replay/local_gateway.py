"""Run a local gateway with development fact services and a simulated tool server."""
import contextlib
import hashlib
import importlib.util
import os
from pathlib import Path
import socket
import subprocess
import tempfile
import time
import urllib.request
from typing import Dict, Iterator, Optional, Tuple

ROOT = Path(__file__).resolve().parents[2]
EXAMPLE = ROOT / "examples/support-refund"
BIN = Path(os.environ.get("CONTEXTOS_BIN", ROOT / "target/debug"))
KEY = "dev-key-0123456789abcdef0123456789abcdef"


def development_services():
    """Load the example services with fresh in-memory approval state."""
    spec = importlib.util.spec_from_file_location("dev_services", EXAMPLE / "dev_services.py")
    dev = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(dev)
    return dev


def free_port() -> int:
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


@contextlib.contextmanager
def local_gateway(tools, extra: str = "", capabilities: Optional[Dict[str, Path]] = None,
                  pack: Optional[Path] = None, services: Optional[Dict[str, str]] = None,
                  approvals: Optional[str] = None, approvals_token_env: Optional[str] = None,
                  config_path: Path = EXAMPLE / "contextosd.toml",
                  providers: Optional[Dict[str, Tuple[str, str]]] = None) -> Iterator[Tuple[str, str]]:
    """Runs contextosd with `extra` appended to the configuration, the manifests in
    `capabilities` (support-refund file name to replacement) and `pack` swapped in;
    yields its base URL and API key. `services`, when given, receives the URL of each
    development fact service (authority, constraints, approvals). `approvals`, when given,
    is the URL of an approval service to use instead of the development one, called with
    the key in the environment variable `approvals_token_env` when given. `providers` does
    the same for any of the three: name to (URL, key environment variable).
    Other examples can supply a config using the same development port placeholders."""
    dev = development_services()
    providers = dict(providers or {})
    if approvals is not None:
        providers["approvals"] = (approvals, approvals_token_env)
    ports = {name: free_port() for name in ("authority", "constraints", "approvals", "server")}
    for name, handler in (("authority", dev.authority), ("constraints", dev.constraints),
                          ("approvals", dev.approvals)):
        if name in providers:
            continue
        dev.serve(ports[name], handler)
        if services is not None:
            services[name] = f"http://127.0.0.1:{ports[name]}"
    config = config_path.read_text()
    config = config.replace("127.0.0.1:8080", f"127.0.0.1:{ports['server']}")
    for name, default in (("authority", 7701), ("constraints", 7702), ("approvals", 7703)):
        config = config.replace(f"127.0.0.1:{default}", f"127.0.0.1:{ports[name]}")
    for name, (url, token_env) in providers.items():
        replacement = url + (f'"\ntoken_env = "{token_env}' if token_env else "")
        config = config.replace(f"http://127.0.0.1:{ports[name]}", replacement)
    # Route every adapter to the example's local tools.
    config = config.replace("http://127.0.0.1:7704/mcp", tools.url)
    for name, path in (capabilities or {}).items():
        config = config.replace(f'"examples/support-refund/capabilities/{name}"', f'"{path}"')
    if pack is not None:
        config = config.replace('"examples/support-refund/pack.json"', f'"{pack}"')
    config = config.replace('"examples/', f'"{ROOT}/examples/')
    config = config.replace("sha256:REPLACED_BY_RUN_SH", "sha256:" + hashlib.sha256(KEY.encode()).hexdigest())
    config += extra
    with tempfile.TemporaryDirectory(prefix="contextos-replay-") as tmp:
        path = Path(tmp) / "contextosd.toml"
        path.write_text(config)
        with (Path(tmp) / "server.log").open("w") as log:
            server = subprocess.Popen([str(BIN / "contextosd"), "--config", str(path)], cwd=ROOT,
                                      env={**os.environ, "CONTEXTOS_AUDIT_SEED": "11" * 32, "RUST_LOG": "warn"},
                                      stdout=log, stderr=log)
        try:
            base = f"http://127.0.0.1:{ports['server']}"
            for _ in range(100):
                if server.poll() is not None:
                    raise RuntimeError((Path(tmp) / "server.log").read_text())
                try:
                    urllib.request.urlopen(base + "/readyz", timeout=1)
                    break
                except OSError:
                    time.sleep(0.1)
            else:
                raise RuntimeError("the local gateway did not become ready")
            yield base, KEY
        finally:
            server.terminate()
            server.wait()
