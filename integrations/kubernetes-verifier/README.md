# Kubernetes workload verifier

Serve one agent release per issuer configuration. This reference service
derives the workload identity and leaf certificate digest from mutual TLS,
looks up the named pod and verifies a builder's detached Ed25519 signature.
It signs only measurements consistent with all three. See the
[workload guide](../../docs/WORKLOAD_ATTESTATION.md) for the gateway settings.

## Trust inputs

- Issue a short-lived client certificate with a dedicated workload CA.
  The single [SPIFFE URI SAN](https://spiffe.io/docs/latest/spiffe-specs/x509-svid/)
  must be `spiffe://DOMAIN/ns/NAMESPACE/sa/ACCOUNT/pod/POD_UID`. Require
  the issuer to establish all selectors. Both the verifier and the gateway
  must authenticate the same leaf directly. Set both run identity fields
  to this URI. Use one workload per pod and prohibit shared keys.
- Give the verifier a projected [Kubernetes service account](https://kubernetes.io/docs/tasks/run-application/access-api-from-pod/)
  with only `get` on pods in the selected namespace. Mount its `token` and
  `ca.crt` in the configured directory. Use a separate service account for the agent.
- Mount a trusted builder public key in PEM format. Have that builder sign the
  **exact statement bytes** using Ed25519 and supply the raw 64-byte signature.
  This profile uses an [in-toto v1 statement with SLSA provenance](https://slsa.dev/spec/v1.2/provenance)
  with a single subject named by the repository, a `sha256` digest and an
  exact `predicate.runDetails.builder.id`. Supply the unwrapped statement
  and detached signature. A Sigstore bundle requires separate verification.
- Use a separate random 32-byte hex issuer seed accessible only to the
  verifier. Configure its public key under `workload.verifiers`. Pin the
  release digest to the image manifest for the actual platform. The runtime
  image ID must be the same repository and digest (optionally prefixed by
  `docker-pullable://`). Unsupported formats, sidecars, init and ephemeral
  containers, unready pods and terminating pods are refused.

## Run

Install `requirements.txt` in a dedicated environment with Python 3.9+
and build `ctx`. Replace all example values, including the absolute path
of the trusted executable. Mount the configuration and trust inputs read-only.

```json
{
  "ctx": "REPLACE_WITH_ABSOLUTE_CTX_PATH",
  "listen": "127.0.0.1", "port": 8443,
  "server_cert": "server.crt", "server_key": "server.key", "workload_ca": "agents.crt",
  "service_account_dir": "kube", "namespace": "agents", "service_account": "support",
  "trust_domain": "example.org", "container": "agent", "repository": "registry.example.org/support",
  "builder": "https://build.example.org/support", "builder_key": "builder.pem",
  "statement": "provenance.json", "signature": "provenance.sig",
  "kid": "issuer-1", "seed_file": "issuer.hex", "ttl_seconds": 120,
  "tenant_id": "tenant_acme_prod", "agent_id": "agt_support",
  "admitted_by": "svc_orchestrator", "audience": "support-prod",
  "release": {"artifact_type":"agent_release", "artifact_id":"agt_support",
              "version":"1", "sha256":"sha256:REPLACE_WITH_IMAGE_DIGEST"}
}
```

Run `python verifier.py config.json`. For in-cluster service, change `listen`
to the pod interface, restrict ingress and provision a service DNS certificate.
A POST to `/v1/proofs` accepts `{"pod":"one","run_id":"run_1"}`. For renewal
also send `renew_from` containing the gateway's current workload status.
The runtime checks that predecessor when installing the signed renewal.

```python
from client import verifier

obtain = verifier(host, 8443, ca, cert, key, pod_name, run_id)
admission["workload_attestation"] = obtain()
# After admitting the same run with the same TLS leaf, supervise this loop.
run.maintain_workload(obtain, stop=stop_event)
```

Each call reads the current certificates and token. To rotate an executor
certificate use the gateway's handoff procedure. A replacement pod has a new
identity and needs a new run. Stop work if the verifier refuses or is
unavailable. Proof lifetime is capped at five minutes and leaf expiry.

This service trusts the cluster control plane, credential issuer, builder,
node and deployment policy. It cannot inspect live process memory, mounts,
command overrides or mutable code loaded after startup. Enforce those
restrictions at admission. Before deployment, exercise your real certificate
issuer, container runtime image ID format, RBAC and credential rotation.
The integration test uses real TLS and signatures with a local API fixture.

```sh
cargo build --locked -p ctx
python3 -m unittest discover -s integrations/kubernetes-verifier -v
```
