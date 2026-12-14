# ADR-0009: The endpoint service and its local protocol

Status: implemented in the coding-agent endpoint (v0.1.0-alpha.27).
Date: 2026-12-06.

## Context

Every hook event started a new `ctx` process that loaded the policy, compiled the
secret detectors, read the ledger and decided. Recovery of abandoned claims ran only
when some agent next proposed a tool call, so a claim abandoned at the end of the
day stayed unresolved until the next session. The
[endpoint platform plan](../design/endpoint-platform.md) (P1.1) calls for one
long-running process per user, and for managed deployments under its own identity,
with hooks as its clients.

## Decision

**One service, the same decisions.** `ctx endpoint serve` runs the service
(`contextos-endpointd`). It loads the policy once, reloads it when its files change
(a policy that no longer verifies is loaded as invalid, so the service fails closed
rather than keep an older one) and runs the recovery sweep on a timer
(`[service] sweep_secs`, default 60). A hook event is decided by the same function as
in the hook process, `hook::claude_code`, under the loaded policy; the service only
changes where the policy comes from and how the agent's environment arrives.

**The protocol** (`contextos_endpoint::service::wire`, version 1). One request and one
response per connection over a Unix domain socket, each a frame of a 4-byte
big-endian length and JSON:

```json
{"v": 1, "id": "req_…", "sent_at": 1796000000, "verb": "hook", "body": {"agent": "claude-code", "event": {…}, "env": {…}}}
{"v": 1, "id": "req_…", "ok": true, "body": {"stdout": "…", "exit_code": 0}}
{"v": 1, "id": "req_…", "ok": false, "error": {"code": "unauthorized", "message": "…"}}
```

Unknown fields, another version, an id outside 8–64 letters, digits, `-` and `_`, and
a frame over 16 MiB are refused. A request more than 60 s from the service's clock is
refused (`stale`); an id seen in the last two minutes is refused (`replayed`). Reading,
deciding and answering are bounded by `[service] request_timeout_ms` (default 10 s),
and connections past `max_connections` (default 64) are refused as `busy`. A
connection's slot is held until its decision finishes, even after the caller was
told it timed out, and decisions run on at most `max_connections` threads, so the
limit bounds work in progress. A caller holding no role is refused before anything it
sends is read. Request ids and session bindings are counted per user, so one user
filling them refuses only itself. The timer (reload, sweep) runs on its own thread.
The files a decision reads at paths the agent chooses (Git, kubeconfig and cloud CLI
configuration, scripts) are opened without blocking and read only when they are
regular files of at most 4 MiB, so a FIFO or device cannot stall a decision.

**Callers and verbs.** The service names each caller by the kernel's peer
credentials (`SO_PEERCRED` on Linux, `getpeereid` on macOS) and authorizes each verb
by role:

| Verb | Role | Default holders |
| --- | --- | --- |
| `hook` | agent | the service's user |
| `revoke` | approver | the service's user under `individual`, nobody otherwise |
| `holds` | reconciler | as approver |
| `sweep`, `reload`, `shutdown` | admin | as approver |
| `health` | any role | — |

`[service] agent_uids`, `approver_uids`, `reconciler_uids` and `admin_uids` name
holders; in a managed deployment they arrive in the signed policy bundle. A session id
is bound to the user it was first seen from; another user's events for it are refused
(`foreign_session`).

Peer credentials name a user, not an agent session or a person: any process of that
user can connect and present any session id it has seen. They keep users apart and
gate the verbs; they are not evidence that anyone approved an operation, which still
takes a recorded (and, where approvers are listed, signed) approval.

**The socket.** By default `endpointd.sock` in the state directory, or
`$CONTEXTOS_ENDPOINT_SOCKET`. The service refuses to bind in a directory other users
can write, never replaces a live service or a file that is not a socket, and sets the
socket's mode from `[service] socket_mode` (`0600`, or `0660` for agents in the
service's group, which needs a setgid socket directory or a service manager that sets
the group). The hook refuses a socket that is not owned by its own user, root or
`$CONTEXTOS_ENDPOINT_SERVICE_UID`, or that sits in a directory others could write.

**Without the service.** When no answer arrives (no socket, an untrusted one, a
timeout, `busy`), the hook decides in its own process if the profile is `individual`
and `[service] required` is unset, as before the service existed. Under `managed`,
`high_assurance` or `required = true` it refuses the tool call. A refusal of this
caller by the service (`unauthorized`, `foreign_session`) is never bypassed. A tool
result is still redacted from the detectors alone. `ctx endpoint install` sets the
hook's `--wait` for the service below the agent's hook timeout, so the hook's own
answer, not the agent's timeout handling, is what counts. A missing
answer is not evidence that nothing ran: a claim the service made before a timeout is
recovered from the ledger like any other.

**The agent's environment.** The analysis reads the agent's environment (`HOME`,
`KUBECONFIG`, `AWS_PROFILE`, the values of named secrets to redact) as the hook
process read its own. The hook sends it in the request body, over a socket only the
permitted users can reach, never in process arguments; the service does not persist
it. It is asserted by the caller, as it was before.

## Consequences

- Decision parity is tested: a corpus of 40 events (harmful and benign tool calls,
  their results, session and prompt events) gives the same answers in process, through
  the service directly and through its socket, under a plain and a managed, routed
  policy.
- The hook process is still the `ctx` binary: process start is most of a hook's
  latency (about 11 ms of 15 on the reference machine), so the gain is the decision's
  CPU, not the process. A smaller client binary is possible later.
- The executor (`ctx endpoint exec`) and the administrative commands still work on the
  state directory directly. Moving state under the service's identity, so an agent
  running as the developer cannot write it, is the next milestone (P1.2); until then
  the service does not protect state from its own user.
- Session bindings are kept in memory and start empty after a restart. An event
  without a session id binds no user.
- Roles, `required` and the sweep interval follow a reloaded policy; `socket_mode`,
  `max_connections` and `request_timeout_ms` apply when the service starts. A changed
  policy is in force within about a second.
- A service running under its own identity reads the files a decision consults with
  its own permissions, not the agent's: where it cannot read the user's `~/.kube` or
  `~/.aws`, identities are unresolved (an over-block), and where it can read what the
  agent cannot, the decision may reveal that the file exists. Parity is established
  for a service running as the agent's user; reading such files on the client side
  belongs with protected state (P1.2).
- A decision the service completes after the hook gave up leaves a claim that the
  sweep later holds (or drops, under `individual`); a duplicate delivery of the event
  is refused by the ledger, not by the service.
- Windows is not supported: the protocol needs a named-pipe transport there.
