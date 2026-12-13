# ContextOS for Python

Two modules, one package:

- `contextos.client` (and `contextos.aio` for asyncio) talks to `contextosd` over
  HTTP. Standard library only: no compiled code, no dependencies.
- `contextos` itself is the kernel, in-process, through a compiled extension
  (`contextos._native`). You need it only to embed the kernel without a server.

`python -m contextos.replay` replays recorded tool calls through a gateway and reports
what it would have refused, held or sent for approval
([example](https://github.com/contextosai/ContextOS/tree/main/examples/replay)).

## Install

```sh
pip install --pre contextos-client
```

Published on PyPI as `contextos-client` from 0.1.0-alpha.13; the module is still
`import contextos`. Linux (x86_64 and aarch64, glibc 2.28 or newer) and macOS on
Apple silicon get a wheel with the compiled kernel. Every other platform gets
a pure-Python wheel with the HTTP client only; kernel calls there raise
`native_unavailable`. Use the client release that matches your `contextosd`: before its
first admission the client warns (`VersionMismatchWarning`) when the server is another
release, and refuses (`IncompatibleServer`) a server with another API generation.

## The HTTP client (most agents)

From a checkout instead of the package index, put the package on your path or copy
`bindings/python/contextos/` into your project:

```sh
export PYTHONPATH=/path/to/ContextOS/bindings/python
python3 -c "from contextos.client import Client; print('ok')"
```

Try it against a local server: `./examples/dev-server.sh` prints `CONTEXTOS_URL` and
`CONTEXTOS_TOKEN`, and `examples/support-refund/requests/run.json` is a run you can
admit. `examples/frameworks/` shows the Python client inside eight agent frameworks
(plus three Node/TypeScript examples using `bindings/node`).

For mutual TLS, pass a dedicated SSL context to either `Client` or
`AsyncClient`. Server certificate and hostname verification must stay on.
With [workload attestation](../../docs/WORKLOAD_ATTESTATION.md), attach the
verifier's proof before admission and keep using that certificate until renewal.

```python
import ssl
from contextos.client import Client

tls = ssl.create_default_context(cafile="gateway-ca.pem")
tls.load_cert_chain("workload.pem", "workload.key")
client = Client(url, token=token, tls_context=tls)
body["workload_attestation"] = verifier_proof
run = client.admit(body)
```

To [schedule same-certificate renewals](../../docs/WORKLOAD_ATTESTATION.md#schedule-renewals),
supervise `run.maintain_workload(verify, stop=stop, on_event=observe)` in
a worker with a `threading.Event`. For `AsyncRun`, await the method with
an async verifier and an `asyncio.Event`. The verifier receives current
workload status and returns a fresh signed renewal. Check the plan with
`run.workload_schedule()` and stop the worker before certificate rotation.
If a `renewed` event carries an `escalation_id`, the run is still
[quarantined](../../docs/WORKLOAD_ATTESTATION.md#quarantine-a-run-on-loss-of-trust).
Check `run.workload_status()` for the active hold.

Use `run.workload_status()` to obtain the current reference for the verifier.
Refresh the proof with `run.renew_workload(renewal)`. To rotate the certificate,
use a client configured with the new certificate and call
`successor.renew_workload(run.run_id, renewal, run.executor_generation)`,
then `successor.attach(run.run_id, run.trace_id, run.principal_chain)`.
The async client provides the same methods as coroutines.

`run.check_tool_call(capability_id, args, ...)` answers what `run.call_tool` would do
with the same call (`allowed`, `approval_required`, `escalation_required`, `blocked` or
`rejected`, with reason codes and obligations) without effect: nothing is requested,
reserved or sent, and the check is audited. It is advisory; `not_evaluated` names what
only dispatch decides.

`client.plan(pack_ref, run_context, intent=None)` (`compile` scope) answers, before any
request, what a pack lets that principal do: each rule applies `always`, or `when` /
`unless` a residual condition over `request.*` holds. `client.reload_packs()`
(`control` scope) has the server re-read its pack sources and add new versions.

## The embedded kernel

The platform wheels above include it. To build the extension yourself, use
[maturin](https://www.maturin.rs/) (needs the Rust toolchain):

```sh
python3 -m pip install maturin
python3 -m pip install ./bindings/python    # or: cd bindings/python && maturin develop
python3 -c "import contextos; print(contextos.__version__)"
```

Without it, `import contextos` still works for the client; kernel calls raise an error
that says to build the extension.
