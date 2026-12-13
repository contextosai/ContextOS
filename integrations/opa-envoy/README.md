# OPA and Envoy with ContextOS

This example puts a restricted refund API behind two Envoy external
authorization filters. The original request goes to `contextosd` for
actual dispatch. No route sends requests directly to the payments tool.

1. The [OPA Envoy plugin](https://www.openpolicyagent.org/docs/envoy/primer)
   evaluates [access.rego](access.rego). It checks the exact path, method,
   run, capability, amount and a per-run ceiling from trusted data. Unknown
   runs are denied. Envoy sends the complete body and two selected headers
   to OPA. Treat it as a trusted recipient of the arguments.
2. The [Envoy HTTP authorization filter](https://www.envoyproxy.io/docs/envoy/latest/configuration/http/http_filters/ext_authz_filter)
   calls `/v1/ext-authz` with the original path appended. ContextOS applies
   its own checks using the caller's credential and the executor generation.
   Approval requirements and refusals stop the request.
3. Only after both filters allow it does Envoy send the unmodified envelope
   to `POST /v1/runs/{run_id}/tool-calls`. The runtime repeats the checks,
   reserves budget, claims the operation and records the provider outcome.
   Preflight alone has no authority to execute.

## Exercise the integration

Use Python 3.9+, Docker and the development binaries. From the source root run

```sh
cargo build --locked -p contextosd
python3 integrations/opa-envoy/demo.py
```

In the release archive set `CONTEXTOS_BIN="$PWD/bin"`. The test uses
digest-pinned OPA and Envoy images, temporary local services and synthetic
refunds. On Linux the containers use host networking and listen on loopback.
Docker Desktop and OrbStack must support `host.docker.internal` reaching
host loopback. The demo checks both the number of audited preflights and
the number of requests actually received by the provider.

## Deployment boundaries

[filters.py](filters.py) generates a local Envoy v3 configuration. Both
filters deny on failure and limit bodies to 64 KiB with partial messages
disabled. The sample uses development HTTP and API keys. Use protected
transports for real traffic, configure trusted admission data through OPA
bundles and prevent direct access to the provider. Never derive the run
ceiling from a caller-supplied amount. A terminating proxy cannot preserve
a workload's client certificate binding. Use TLS passthrough to the runtime
for certificate-bound runs and place policy controls at the trusted caller.

The live Rego policy is independent of the existing `ctx import-policy`
command, which translates a restricted OPA JSON decision table or Cerbos
resource policy to a pack. Use `ctx simulate` to review the effect of a
candidate pack on recorded cases before routing live traffic.
