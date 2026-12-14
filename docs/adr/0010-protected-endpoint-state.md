# ADR-0010: Protected, durable endpoint state

Status: implemented in the coding-agent endpoint (v0.1.0-alpha.27).
Date: 2026-12-06.

## Context

The endpoint's security state is the policy and its trust anchors, approvals,
execution grants and their redemption markers, the operation ledger, holds,
reconciliations, the journal and the device key. It lived in a directory owned by the
developer. The policy denies the agent writes there, but an agent that runs other
programs as the developer can get around that. The
[endpoint service](0009-endpoint-service.md) gives the state an owner other than the
developer. This ADR also settles how state transitions survive a crash, and what
happens when state cannot be read or durably written.

## Storage: evaluation

The [endpoint platform plan](../design/endpoint-platform.md) asks whether a
transactional embedded store should replace the file store. The candidates were:

- SQLite, through a C library binding;
- redb and sled, pure-Rust key-value stores;
- LMDB.

The file store is kept. Every transition the endpoint makes is one of three kinds:
- a write of one record;
- an exclusive creation of one marker;
- an ordered pair of those, arranged so that a crash between them fails safe.

The file store makes each of these atomic and durable on its own.

The trade-offs:
- **What a transactional store would add:** atomic writes across several records.
  None of the transitions below needs that.
- **What it would cost:** a second storage path for the same records (the Tower
  export, `ctx endpoint journal` and the existing directories are files), a migration,
  and, for SQLite, C code in the component that holds the policy.
- **What the file store already gives:**
  - records an operator can inspect and back up with ordinary tools;
  - a hash-chained journal;
  - per-directory locks that already serialize the service, the in-process hook and
    the executor.

The decision is revisited if a future transition needs atomic writes across several
records: a telemetry outbox with high volume, or a ledger index. redb would be the
first candidate there, as pure Rust.

## Decision

**Durable writes.**
- Every record is written to a temporary file, flushed to disk (`fsync`), renamed
  over the old one, and its directory is flushed too.
- A journal flush is flushed to disk before the state naming its new head is written.
- Markers (an approval's use, a grant's redemption) are created exclusively, and
  flushed with their directory.
- An error at any of these steps is returned, not ignored. The caller does not act
  as if the write happened: a marker that could not be made durable redeems nothing.
- Records are created readable by their owner only (`0600`), the device key
  included, from the moment the file exists.

**Unreadable is not absent.**
- **A policy:** one that cannot be read (no permission, an I/O error, a directory in
  its place) is invalid, so everything but reads is denied. Before, it was taken as
  "no policy installed" and the defaults applied. A hook running as the developer,
  unable to read a managed policy, would have decided by the defaults.
- **Markers:** a redemption marker, use marker, revocation record or approvers-seen
  marker that cannot be checked counts as present. The grant counts as redeemed, the
  approval as used, the id as revoked.
- **Records:** an unreadable hold or operation still fails the decision closed, as
  before ([ADR-0008](0008-operation-attempts-and-resource-identity.md)).

**Crash safety of each transition.**

| Transition | How |
| --- | --- |
| Approval use | Exclusive, durable marker named for the approval's content: exactly one decision gets it |
| Execution claim | Durable ledger record, written before the redemption and before anything runs |
| Grant redemption | Exclusive, durable marker, after the claim: a failure withdraws the claim and nothing runs |
| Operation state | Durable rewrite of the record under the ledger lock; the attempt and generation fence stale writers |
| Outcome | Terminal record written before the operation is removed; failure keeps the claim, which the sweep holds |
| Hold | Written before the claim it replaces is removed |
| Reconciliation | Record under `reconciled/` written before the hold is released; a journal entry that fails is reported |
| Audit evidence | Journal lines flushed to disk before the session state names the new head |
| Telemetry outbox | None yet: reports are sent synchronously and a failed one is retried at the next report |

**Service-owned state.**
- **Starting:** under `managed` and `high_assurance`, the service refuses to start
  unless all of the following hold:
  - the state directory is its own, with no access for others (`0700`, or `0750`
    for a group no agent's user belongs to);
  - no directory on the way to it is writable by anyone but root and the service's
    user, unless sticky;
  - the path it is given is already resolved: no symbolic link on the way, which
    whoever can write the directory holding it could repoint. The service resolves
    the path once at start and uses only that;
  - on Linux, neither the directory nor a trusted file carries a POSIX access control
    list, which could grant what the mode bits do not show;
  - the policy, trust, approvers-seen, device and MCP pin files are the service's
    (or root's) own regular files, with one link, writable by no one else;
  - its user is not one of the agents' users.
- **While running:** it checks again on every tick. When the protection is gone, it
  decides as under an invalid policy, denying everything but reads, until the
  protection is restored. Health reports it under `state`.
- **Under `individual`:** the state stays the developer's, and health reports it as
  unprotected.

**The developer's commands through the service.** With the state unwritable to the
developer, every change goes through a verb whose role the service checks:

- **`exec_begin` and `exec_end` (agent):** they split `ctx endpoint exec`.
  - The service checks that the ticket's session belongs to the caller before
    using anything up, then claims the ticket and decides it again, with the
    executor's environment.
  - It returns the ticket, the executor settings without the credential sources,
    and the credentials the ticket qualifies for. A credential stored where only the
    service can read it is therefore released only for a ticket that has just been
    claimed.
  - The command runs in the executor's process, as the developer, under the
    configured confinement.
  - Only the user that claimed a ticket can report it, once. The service records the
    outcome and returns the output redacted.
  - A claim never reported is forgotten after the executor's timeout, and the sweep
    holds it.
  - Under `managed`, the executor runs nothing without the service.
- **`approve`, `authorize`, `revoke`, `reviews` (approver), `reconcile` and `holds`
  (reconciler):** `ctx endpoint` and the service share one implementation, the
  `operator` module. Outside `individual`, a caller who also holds the agent role
  must sign with an approver key listed in `trust.json`. An agent acting as its user
  can connect as that user, but cannot produce the signature without the key's
  passphrase.
- **Administration of the trusted files themselves** (policy installation, trust
  anchors, MCP pins, enrollment) is done as the service's user, on the files directly.

**Migration.** An endpoint moves by having its directory moved, given to the
service's user, set to `0700`, and its policy switched to `managed`. Records keep
their meaning:
- holds stay held;
- approvals still wait;
- revocations still revoke;
- a claim keeps the recovery rule of the profile it was made under. Migrating does
  not strengthen a guarantee the claim was not made with.

## Consequences

- What is established: a process running as the developer cannot read or change the
  trusted state, or replace the directory that holds it, under the managed profile.
  This is tested across real users on Linux.
- What is not claimed: protection from root, from anyone able to act as the service's
  user, or from a hostile local administrator. On macOS the same checks run in a
  single-user test only; across users they are unverified there.
- The executor still runs as the developer. The service's checks govern what it is
  given (the ticket, credentials), not what else the developer's processes do.
  Confining the agent itself is the high-assurance profile's work.
- A credential the service releases for a claimed ticket reaches a process of the
  developer's user, as it did when the executor read it itself. What is new is that
  the developer's other processes cannot read the file it comes from.
- The service reads the files a decision consults (Git, kubeconfig, cloud
  configuration) with its own permissions. Where it cannot read the developer's,
  identities are unresolved, which over-blocks
  ([ADR-0009](0009-endpoint-service.md)).
- A revoked task authorization stays revoked: its signed record written again is
  refused, and does not count if it reappears on disk.
- macOS access control lists are not checked (they are not visible as extended
  attributes); an administrator who adds one to the state directory grants what it
  says. On Linux, POSIX ACLs are refused.
- The cross-user checks are `scripts/endpoint-crossuser.sh`, run as root in a
  throwaway Linux container.
- A `0750` state directory lets its group read the state. Whether an agent's user is
  in that group is not checked; the documentation says to use a group none of them
  belongs to.
