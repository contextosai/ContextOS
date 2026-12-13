"""Real local mTLS, signed build evidence, a Kubernetes API fixture and the ctx signer."""
import base64
import hashlib
import http.client
import ipaddress
import json
import os
import ssl
import tempfile
import threading
import unittest
from datetime import datetime, timedelta, timezone
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec, ed25519
from cryptography.x509.oid import NameOID

from verifier import Verifier
from client import verifier

UID = "9c8c8e1e-8554-1234-9444-123456abcdef"
URI = "spiffe://test.local/ns/agents/sa/support/pod/" + UID
REPOSITORY = "registry.example.org/support"
IMAGE = REPOSITORY + "@sha256:" + "ab" * 32
SEED = os.urandom(32)


def cert(root, name, issuer=None, names=()):
    key = ec.generate_private_key(ec.SECP256R1())
    dn = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, name)])
    now = datetime.now(timezone.utc)
    ca = issuer is None
    builder = (x509.CertificateBuilder().subject_name(dn).issuer_name(dn if ca else issuer[0].subject)
               .public_key(key.public_key()).serial_number(x509.random_serial_number())
               .not_valid_before(now - timedelta(minutes=1)).not_valid_after(now + timedelta(hours=1))
               .add_extension(x509.BasicConstraints(ca=ca, path_length=None), critical=True)
               .add_extension(x509.KeyUsage(True, False, False, False, False, ca, ca, None, None), critical=True))
    if names:
        builder = builder.add_extension(x509.SubjectAlternativeName(names), False)
    signed = builder.sign(key if ca else issuer[1], hashes.SHA256())
    (root / (name + ".crt")).write_bytes(signed.public_bytes(serialization.Encoding.PEM))
    (root / (name + ".key")).write_bytes(key.private_bytes(
        serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8, serialization.NoEncryption()))
    return signed, key


class Kube(BaseHTTPRequestHandler):
    def do_GET(self):
        if self.headers.get("Authorization") != "Bearer fixture" or self.path != "/api/v1/namespaces/agents/pods/one":
            self.send_error(403)
            return
        self.send_response(200)
        self.end_headers()
        self.wfile.write(json.dumps(self.server.pod).encode())

    def log_message(self, *_):
        pass


class Tests(unittest.TestCase):
    def serve(self, server):
        self.addCleanup(server.server_close)
        self.addCleanup(server.shutdown)
        threading.Thread(target=server.serve_forever, daemon=True).start()
        return server

    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        root = self.root = Path(tmp.name)
        ca = cert(root, "ca")
        cert(root, "server", ca, [x509.IPAddress(ipaddress.ip_address("127.0.0.1"))])
        self.peer, _ = cert(root, "peer", ca, [x509.UniformResourceIdentifier(URI)])
        cert(root, "ambiguous", ca, [x509.UniformResourceIdentifier(URI)] * 2)
        kube = self.kube = ThreadingHTTPServer(("127.0.0.1", 0), Kube)
        tls = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        tls.load_cert_chain(root / "server.crt", root / "server.key")
        kube.socket = tls.wrap_socket(kube.socket, server_side=True)
        kube.pod = {"apiVersion": "v1", "kind": "Pod",
                    "metadata": {"namespace": "agents", "name": "one", "uid": UID},
                    "spec": {"serviceAccountName": "support", "containers": [{"name": "agent", "image": IMAGE}]},
                    "status": {"phase": "Running", "containerStatuses": [
                        {"name": "agent", "imageID": IMAGE, "state": {"running": {}}, "ready": True}]}}
        self.serve(kube)
        builder = ed25519.Ed25519PrivateKey.generate()
        (root / "builder").write_bytes(builder.public_key().public_bytes(
            serialization.Encoding.PEM, serialization.PublicFormat.SubjectPublicKeyInfo))
        data = json.dumps({"_type": "https://in-toto.io/Statement/v1",
                           "predicateType": "https://slsa.dev/provenance/v1",
                           "predicate": {"runDetails": {"builder": {"id": "builder"}}},
                           "subject": [{"name": REPOSITORY, "digest": {"sha256": "ab" * 32}}]}).encode()
        (root / "statement").write_bytes(data)
        (root / "signature").write_bytes(builder.sign(data))
        (root / "token").write_text("fixture")
        (root / "seed").write_text(SEED.hex())
        binary = Path(__file__).resolve().parents[2] / "target/debug/ctx"
        self.cfg = {"tenant_id": "tenant_test", "agent_id": "agt_support", "admitted_by": "svc_runner",
                    "audience": "test", "trust_domain": "test.local", "namespace": "agents", "container": "agent",
                    "service_account": "support", "release": {"artifact_type": "agent_release",
                        "artifact_id": "agt_support", "sha256": "sha256:" + "ab" * 32, "version": "1"},
                    "api_host": "127.0.0.1", "api_port": kube.server_port, "service_account_dir": root,
                    "builder": "builder", "repository": REPOSITORY, "builder_key": root / "builder",
                    "statement": root / "statement", "signature": root / "signature", "seed_file": root / "seed",
                    "ctx": os.environ.get("CTX_BIN", str(binary)), "ttl_seconds": 60, "kid": "k", "port": 0,
                    "server_cert": root / "server.crt", "server_key": root / "server.key", "workload_ca": root / "ca.crt"}
        self.server = self.serve(Verifier(self.cfg))

    def post(self, peer="peer", **params):
        tls = ssl.create_default_context(cafile=str(self.root / "ca.crt"))
        tls.load_cert_chain(self.root / (peer + ".crt"), self.root / (peer + ".key"))
        conn = http.client.HTTPSConnection("127.0.0.1", self.server.server_port, context=tls, timeout=8)
        try:
            conn.request("POST", "/v1/proofs", json.dumps(dict(pod="one", run_id="run_1", **params)),
                         {"Content-Type": "application/json"})
            r = conn.getresponse()
            return r.status, json.loads(r.read())
        finally:
            conn.close()

    def test_certificate_bound_admission_and_renewal(self):
        obtain = verifier("127.0.0.1", self.server.server_port, self.root / "ca.crt", self.root / "peer.crt",
                          self.root / "peer.key", "one", "run_1")
        proof = obtain()
        claims = {k: self.cfg[k] for k in ("audience", "tenant_id", "agent_id", "admitted_by", "release")}
        claims.update(run_id="run_1", workload_identity=URI, measured_at=proof["measured_at"],
                      expires_at=proof["expires_at"], client_cert_sha256="sha256:" +
                      self.peer.fingerprint(hashes.SHA256()).hex())
        statement = json.dumps({"claims": claims, "kid": "k"}, sort_keys=True, separators=(",", ":")).encode()
        digest = "sha256:" + hashlib.sha256(statement).hexdigest()
        key = ed25519.Ed25519PrivateKey.from_private_bytes(SEED).public_key()
        key.verify(base64.urlsafe_b64decode(proof["signature"] + "=="),
                   ("contextos-workload-attestation-v1:" + digest).encode())
        status = dict(run_id="run_1", current=dict(statement_sha256=digest, revision=0, executor_generation=1),
                      expired=False, verified_kid="k", measured_at=proof["measured_at"], expires_at=proof["expires_at"])
        renewal = obtain(status)
        self.assertEqual(renewal["previous"], status["current"])

    def test_fail_closed_on_ambiguous_identity_stale_pod_or_substituted_build(self):
        self.assertEqual(self.post("ambiguous")[0], 403)
        self.assertEqual(self.post(tenant_id="other")[0], 403)
        pod = self.kube.pod
        for obj, key, value in [(pod["metadata"], "uid", "replaced"), (pod["spec"], "serviceAccountName", "other"),
                                (pod["status"]["containerStatuses"][0], "imageID", "replaced"),
                                (pod["status"]["containerStatuses"][0], "ready", False)]:
            previous, obj[key] = obj[key], value
            self.assertEqual(self.post()[0], 403)
            obj[key] = previous
        (self.root / "statement").write_bytes(b"{}")
        self.assertEqual(self.post()[0], 403)
