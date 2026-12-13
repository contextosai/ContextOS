"""Reference issuer for one tenant, one Kubernetes service account and one release."""
import argparse
import hashlib
import http.client
import json
import os
import re
import ssl
import subprocess
import tempfile
import threading
from datetime import datetime, timedelta, timezone
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

from cryptography import x509
from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey


def require(ok):
    if not ok:
        raise ValueError("unverified workload")


def parse(data):
    def unique(pairs):
        result = dict(pairs)
        require(len(result) == len(pairs))
        return result

    return json.loads(data, object_pairs_hook=unique, parse_constant=lambda _: require(False))


def provenance(cfg):
    """The builder signs the exact bytes of an in-toto v1 statement."""
    key = serialization.load_pem_public_key(Path(cfg["builder_key"]).read_bytes())
    require(isinstance(key, Ed25519PublicKey))
    data = Path(cfg["statement"]).read_bytes()
    key.verify(Path(cfg["signature"]).read_bytes(), data)
    statement = parse(data)
    require(statement["_type"] == "https://in-toto.io/Statement/v1")
    require(statement["predicateType"] == "https://slsa.dev/provenance/v1")
    require(statement["predicate"]["runDetails"]["builder"]["id"] == cfg["builder"])
    release = cfg["release"]
    digest = release["sha256"]
    require(re.fullmatch("sha256:[a-f0-9]{64}", digest))
    require(release["artifact_type"] == "agent_release" and release["artifact_id"] == cfg["agent_id"])
    require(statement["subject"] == [{"name": cfg["repository"], "digest": {"sha256": digest[7:]}}])
    return cfg["repository"] + "@" + digest


def read_pod(cfg, name):
    """Use the mounted service account. Never forward its token on a redirect."""
    require(re.fullmatch(r"[a-z0-9][a-z0-9.-]{0,252}", name))
    account = Path(cfg["service_account_dir"])
    tls = ssl.create_default_context(cafile=str(account / "ca.crt"))
    token = (account / "token").read_text().strip()
    require(token)
    connection = http.client.HTTPSConnection(cfg.get("api_host", "kubernetes.default.svc"),
                                              cfg.get("api_port", 443), timeout=4, context=tls)
    try:
        path = f"/api/v1/namespaces/{cfg['namespace']}/pods/{name}"
        connection.request("GET", path, headers={"Authorization": "Bearer " + token})
        response = connection.getresponse()
        require(response.status == 200)
        data = response.read(2**20 + 1)
        require(len(data) <= 2**20)
        return parse(data)
    finally:
        connection.close()


def identity(cfg, der):
    cert = x509.load_der_x509_certificate(der)
    require(not cert.extensions.get_extension_for_class(x509.BasicConstraints).value.ca)
    usage = cert.extensions.get_extension_for_class(x509.KeyUsage).value
    require(usage.digital_signature and not usage.key_cert_sign and not usage.crl_sign)
    san = cert.extensions.get_extension_for_class(x509.SubjectAlternativeName)
    require(cert.subject or san.critical)
    names = san.value.get_values_for_type(x509.UniformResourceIdentifier)
    require(len(names) == 1)
    prefix = f"spiffe://{cfg['trust_domain']}/ns/{cfg['namespace']}/sa/{cfg['service_account']}/pod/"
    require(names[0].startswith(prefix))
    uid = names[0][len(prefix):]
    require(re.fullmatch("[a-f0-9]{8}(-[a-f0-9]{4}){3}-[a-f0-9]{12}", uid))
    return names[0], uid, cert.not_valid_after_utc


def check_pod(cfg, pod, name, uid, image):
    meta, spec, status = pod["metadata"], pod["spec"], pod["status"]
    require(pod["kind"] == "Pod" and pod["apiVersion"] == "v1")
    require(meta["namespace"] == cfg["namespace"] and meta["name"] == name and meta["uid"] == uid)
    require(not meta.get("deletionTimestamp") and status["phase"] == "Running")
    require(spec["serviceAccountName"] == cfg["service_account"])
    # A pod-level credential cannot identify which sidecar presented it.
    require(not spec.get("ephemeralContainers") and not spec.get("initContainers"))
    require(len(spec["containers"]) == len(status["containerStatuses"]) == 1)
    desired, running = spec["containers"][0], status["containerStatuses"][0]
    require(desired["name"] == running["name"] == cfg["container"])
    require(desired["image"] == image and running["imageID"].removeprefix("docker-pullable://") == image)
    require(running["ready"] is True and "running" in running["state"])


def issue(cfg, der, request):
    require(isinstance(request, dict) and set(request) in ({"pod", "run_id"}, {"pod", "run_id", "renew_from"}))
    require(isinstance(request["run_id"], str) and 0 < len(request["run_id"]) <= 256)
    uri, uid, until = identity(cfg, der)
    image = provenance(cfg)
    measured = datetime.now(timezone.utc)
    pod = read_pod(cfg, request["pod"])
    check_pod(cfg, pod, request["pod"], uid, image)
    require(type(cfg["ttl_seconds"]) is int and 1 <= cfg["ttl_seconds"] <= 300)
    expiry = min(until, measured + timedelta(seconds=cfg["ttl_seconds"]))
    require(expiry > datetime.now(timezone.utc))
    claims = {k: cfg[k] for k in ("audience", "tenant_id", "agent_id", "admitted_by", "release")}
    claims.update(run_id=request["run_id"], workload_identity=uri,
                  client_cert_sha256="sha256:" + hashlib.sha256(der).hexdigest(),
                  measured_at=measured.strftime("%Y-%m-%dT%H:%M:%S.%fZ"),
                  expires_at=expiry.strftime("%Y-%m-%dT%H:%M:%S.%fZ"))
    with tempfile.TemporaryDirectory() as directory:
        path = Path(directory) / "claims.json"
        path.write_text(json.dumps(claims))
        args = [cfg["ctx"], "workload-sign", "--kid", cfg["kid"], "--claims", str(path)]
        if "renew_from" in request:
            previous = Path(directory) / "previous.json"
            previous.write_text(json.dumps(request["renew_from"]))
            args.extend(["--renew-from", str(previous)])
        # Only the signer subprocess sees the mounted signing seed.
        seed = Path(cfg["seed_file"]).read_text().strip()
        output = subprocess.run(args, input=b"", capture_output=True, check=True, timeout=5,
                                env={"CONTEXTOS_WORKLOAD_SEED": seed, "PATH": os.defpath})
        require(expiry > datetime.now(timezone.utc))
        return parse(output.stdout)


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *_):
        pass  # Never log caller-supplied headers or request lines.

    def do_POST(self):
        try:
            require(self.path == "/v1/proofs" and not self.headers.get_all("Transfer-Encoding"))
            require(len(self.headers.get_all("Content-Length", [])) == 1)
            length = int(self.headers["Content-Length"])
            require(0 < length <= 65536 and self.headers.get_content_type() == "application/json")
            data = self.rfile.read(length)
            require(len(data) == length)
            proof = issue(self.server.cfg, self.connection.getpeercert(binary_form=True), parse(data))
            code, body = 200, json.dumps(proof).encode()
        except (ValueError, TypeError, KeyError, AttributeError, IndexError, RecursionError,
                InvalidSignature, x509.ExtensionNotFound, x509.DuplicateExtension):
            code, body = 403, b'{"error":"measurement_refused"}'
        except (OSError, http.client.HTTPException, subprocess.SubprocessError):
            code, body = 503, b'{"error":"verifier_unavailable"}'
        self.send_response(code)
        self.send_header("Content-Type", "application/json")
        self.send_header("Cache-Control", "no-store")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)


class Verifier(ThreadingHTTPServer):
    def __init__(self, cfg):
        self.cfg = cfg
        provenance(cfg)
        require(Path(cfg["ctx"]).is_absolute())
        for field in ("namespace", "service_account", "trust_domain"):
            require(re.fullmatch("[a-z0-9][a-z0-9.-]{0,252}", cfg[field]))
        self.capacity = threading.BoundedSemaphore(16)
        self.tls = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        self.tls.minimum_version = ssl.TLSVersion.TLSv1_2
        self.tls.verify_mode = ssl.CERT_REQUIRED
        self.tls.load_cert_chain(cfg["server_cert"], cfg["server_key"])
        self.tls.load_verify_locations(cafile=cfg["workload_ca"])
        super().__init__((cfg.get("listen", "127.0.0.1"), cfg.get("port", 8443)), Handler)

    def process_request(self, request, client_address):
        if self.capacity.acquire(blocking=False):
            super().process_request(request, client_address)
        else:
            request.close()

    def process_request_thread(self, request, client_address):
        try:
            request.settimeout(6)
            with self.tls.wrap_socket(request, server_side=True) as tls:
                self.finish_request(tls, client_address)
        except OSError:
            pass
        finally:
            self.capacity.release()
            request.close()


if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    parser.add_argument("config", type=Path)
    with Verifier(parse(parser.parse_args().config.read_bytes())) as server:
        server.serve_forever()
