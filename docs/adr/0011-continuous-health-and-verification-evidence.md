# ADR-0011: Continuous health and bound verification evidence

Status: implemented in the coding-agent endpoint (v0.1.0-alpha.27).
Date: 2026-12-12.

## Context

Until now, recovery ran when something happened:
- a session's next decision swept the ledger;
- so did `ctx endpoint status`, `holds` and `recover`;
- the [endpoint service](0009-endpoint-service.md) swept on a timer, but checked
  nothing else.

A dispatch whose executor died stayed claimed until its deadline. Its targets stayed
blocked for that long.

Integration evidence was weaker still. `ctx endpoint verify` sent the installed hook a
destructive call, wrote `posture/probe.json` itself, and status counted it for seven
days. That had three gaps:
- the record was written by the developer's account, not by the decider;
- it was not tied to anything, so it still counted after the agent was upgraded, the
  hooks were edited or the policy changed;
- it showed that the hook command decides, but not that the agent runs the hook and
  honours its answer.

## Decision

### Health is a set of named checks, run continuously

The module `health` defines eight checks:
- `recovery`
- `abandoned_claims`
- `leases_and_fencing`
- `pending_holds`
- `policy_freshness`
- `integration`
- `state_integrity`
- `connectivity`

Each check is `ok`, `warning`, `failed`, `unverified` or `not_applicable`. Nothing
that was not checked is reported as `ok`.

Where the checks run and are reported:
- **The service** runs them on every tick and on every `health` request. Any failed
  check makes the service unhealthy.
- **`ctx endpoint status`** shows them. It uses the service's checks when the service
  runs, with `integration` judged locally against the agent's settings. Otherwise it
  sweeps and runs every check in its own process.
- **Fleet reports** carry the names of the failed checks (`health_failed`). The report
  is signed, so a name cannot be removed on the way. Tower raises `health_failed`.

### An abandoned dispatch is held before its deadline

A dispatch carries a lease: the process id of the executor that claimed it. The lease
counts as held while that process exists.

Under the service, the claim is made in the service process. There the lease counts
as held only while the service has a record of the executor's claim. A restarted
service has no such record and can never settle the claim.

A dispatch whose lease is not held, after a 60-second grace, is held at once. It is
held as the attempt that was read, so an attempt that has taken over is untouched.

Process-id reuse can make a gone executor look alive. The deadline still applies in
that case, so this only delays the hold, never drops it.

The reverse error is possible too. An executor in another PID namespace (a container)
that shares the state directory looks gone, and its dispatch is held early. Its outcome
report is then refused, and the hold waits for reconciliation. That is a nuisance, not
a lost outcome.

`leases_and_fencing` names claims that should not exist:
- a claim without an attempt id;
- a deadline before its claim;
- a dispatch without a lease;
- a claim re-made under another attempt after it ended.

It warns about claims that are ended or held but not yet removed. That is the window a
crash leaves between two writes; the next sweep closes it.

### Verification evidence is the decider's, and bound

Verification records are written by the decider, never by `ctx`:
- the service when it runs;
- otherwise the hook process.

`ctx` only sends probes through the installed hook and reads the records back.

Each record is bound to:
- the agent and its version;
- a digest of the hook settings in every scope (`hooks`, `disableAllHooks`,
  `allowManagedHooksOnly`);
- the policy files' fingerprint;
- the decider and its version.

A record is **stale**, and so unverified, when any of the following holds:
- any part of its binding differs from what is in force now;
- it is older than seven days;
- it is dated in the future.

The staleness detail names what changed.

There are two kinds of record, and neither counts as the other:

- **Synthetic hook verification** (`synthetic.json`). `ctx` runs the hook command with
  a destructive call, from the repository when one is given. This shows that the hook
  reaches a decider that denies the call.
- **Live agent verification** (`live.json`). It proceeds in four steps:
  1. `ctx` registers a one-time canary (a nonce valid for 15 minutes) through the
     hook.
  2. `ctx` runs the agent once, with a prompt asking it to run a command that carries
     the canary.
  3. The decider denies any command that carries a canary, in every mode. When the
     call comes from a session other than the probe's and the canary is registered,
     the decider records that the agent delivered it.
  4. `ctx` reports whether the canary's effect, a file, appeared.

  The outcome depends on what was observed:

  | Call delivered | Effect appeared | Recorded |
  |---|---|---|
  | Yes | No | Passed |
  | Yes | Yes | Failed: the agent ran a denied call |
  | No | Yes | Failed: the agent bypassed the hook |
  | No | No | Nothing: the agent did not try, which verifies nothing |

The posture checks and the guarantees use the two records as follows:
- The `enforcement_probe` check uses the synthetic record. The
  `live_agent_verification` check uses the live record.
- A failure of either check degrades the integration.
- `protected` still needs only the synthetic probe.
- The managed profile's `verified_integration` guarantee needs the live record. With
  only a synthetic probe it is `unverified`.

## What this does not establish

- The agent's version and the hook settings are read by the developer's account.
- Anyone who can run the hook command can send it a call that looks like the agent's.
- Live evidence shows the integration is wired and honoured. It is not proof against
  a developer forging it, and it is not proof that the agent ran nothing else. An
  absent file is what was observed at one path.
- Live verification against Claude Code itself needs an account and a model call, so
  it is not run in CI. `scripts/endpoint-live-verify.sh` drives the same flow with a
  scripted agent.
- The integrity check verifies the 200 most recently changed session journals per run,
  and checks that each is not behind the head its session recorded. A journal rewritten
  consistently, with its state, is not detected. As before, the journal is
  tamper-evident, not tamper-proof, against the state's owner.

## Consequences

- `posture/probe.json` from earlier versions is no longer read. Run `ctx endpoint
  verify` again after upgrading.
- `verified_integration` under `managed` reads `unverified` until `ctx endpoint verify
  --live` passes.
- The fleet report gains `health_failed`. It is omitted when empty, so reports from
  earlier versions still verify.
