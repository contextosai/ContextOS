# ADR-0007: Endpoint authority at dispatch

Status: implemented in the coding-agent endpoint (v0.1.0-alpha.27).
Date: 2026-12-05.

## Context

An independent review of v0.1.0-alpha.26 found four failing probes in the endpoint:

1. An executor ticket issued with a valid approval ran after the approval expired.
   The ticket carried `approved: true`, which kept neither the approval's expiry,
   its approver nor what it covered.
2. Such a ticket ran even when a hold on its target (an earlier operation with an
   unknown outcome) appeared after the approval: one approval cleared every `ask`.
3. An operation claimed before an executor crash stayed pending inside its own
   session's state. Another session proposing the same operation never saw it.
4. Managed hooks without `"onFailure": "block"` were reported as `protected`.

## Decision

**Obligations are typed.** Every `ask` reason of a decision is an obligation of one
kind: action approval, additional authority, policy exception, resource access, data
egress, security review, outcome reconciliation, exclusive operation, break-glass or
evidence verification. An approval satisfies only kinds an approval can satisfy
(never outcome reconciliation, exclusivity, break-glass or evidence verification), and
only the obligations it was granted against. When a decision asks, the endpoint
records the obligations put to the person (`reviews/`); `ctx endpoint approve` binds
the approval to them and to the asking session. An approval granted without a
recorded review covers every approvable obligation, as before. Prohibitions (`deny`)
are not obligations.

**Execution grants replace the boolean.** When a decision uses an approval for a
routed command, the ticket carries an `ExecutionGrant`
(`contextos.endpoint.execution_grant.v1`): the approval itself with its signature,
the requesting agent and session, the action, resolution and policy digests, the task
authorization in force, the obligations covered, and the approval's own expiry. At
dispatch the grant is verified again: same action, session, resources and policy; the
approval unexpired (`now < expires_at`), not revoked, still signed by an approver the
trust file lists now, and actually used by the endpoint; the task authorization still
current. The decision is then taken again with the grant's coverage: an obligation
that appeared since (a hold, a label, a flag) refuses the ticket. A grant is redeemed
once, by an exclusive create. Grant verification failures refuse execution. Tickets
from earlier versions keep `approved` for reading but it carries no authority.

**An endpoint-wide operation ledger replaces per-session pending lists.** Allowed
consequential operations are claimed in `operations/` before they can take effect, by
the hook and again by the executor before dispatch (with its process id as the lease
and a deadline). Claims are settled when the outcome is reported. Interrupted,
timed-out, failed or deadline-passed claims become holds; the hold is written before
the claim is removed, so a storage failure keeps the claim for a later sweep instead
of dropping it. Every decision of every session, and `ctx endpoint status`, `holds`
and `recover`, sweeps the ledger. Exclusive targets (Git pushes and deletions, cloud
changes, publishing) admit one claim at a time, checked and written under the
ledger's lock; uploads and remote shells are recorded but may run side by side.

An `ask` is claimed as well, marked as asked, because a person may accept it at the
agent's prompt and the command then runs. Accepted, it is settled or held like any
claim. Declined, the agent reports nothing: the same session proposing the action
again supersedes it, a session's own unanswered proposals never block its next
decision, and at its deadline it is dropped rather than held. A command
the agent runs in the background reports before it ends, so its claim stays until
the deadline and is then held. The executor's claim is settled only by the executor.
Claims check holds as well as other claims under the ledger's lock, so a hold
written between a decision reading holds and its claim still refuses it, and an
unreadable hold or ledger entry refuses the decision. Obligations no approval can
satisfy (`prior_outcome_unknown`, `operation_in_progress`) are denied rather than
asked, since the agent's own permission prompt is not that authority either.

A shell command's exit code does not establish what it changed, so a failed
consequential command is held, not confirmed. No exactly-once claim is made for
arbitrary commands: the ledger makes a repeat visible while an earlier outcome is
unresolved.

**Reconciliation is its own authority.** It needs evidence and, once approvers are
listed, an approver's signature (`contextos.endpoint.reconciliation.v1`). The record
is kept under `reconciled/`.

**Posture separates installation from enforcement.** Each integration reports named
checks (`passed`, `failed`, `unverified`, `not_applicable`) and a status:
`confined_execution_verified`, `protected`, `partially_protected`,
`observation_only`, `degraded`, `not_installed`, `unsupported`. `protected` requires
every prerequisite passed: managed, locked hooks on every tool and outcome event,
fail-closed handlers, a supported agent version, a valid enforcing policy, a writable
state directory and a passing enforcement probe (`ctx endpoint verify`) from the last
seven days. Unverified never counts as passed. Reports from older endpoints
(`partial`, `unprotected`) still read.

## Ordering and atomicity

The grant's redemption and the ledger claim are two writes. They are ordered so every
interruption fails safe: the claim is written first (a crash after it leaves a claim
that becomes a hold, and nothing ran), then the grant is redeemed (if that fails, the
claim is withdrawn and nothing runs). Lock order is always a session's lock, then the
ledger's; nothing takes them the other way round.

## Consequences

- An approval obtained for one situation does not carry into another: a new label,
  hold or flag asks again. Approvers see what they cover in `approve`'s output.
- Failed consequential commands now need reconciliation before a repeat proceeds
  without asking. Teams whose pushes fail often will see more holds.
- A command the user declines in Claude Code's own prompt leaves an asked claim until
  its deadline (fifteen minutes by default, or the executor timeout plus a minute),
  during which the same exclusive change from another session is denied; then it is
  dropped. An accepted `ask` whose agent never reports back is dropped the same way:
  for a claim that does not depend on the agent, route consequential commands through
  the executor.
- Repeats of operations with unknown outcomes are denied, not asked.
- Tower must be upgraded with endpoints: older Tower rejects the new status names.

## Not addressed here

The persistent endpoint service, protected state under a separate service identity,
deployment profiles and further agent integrations are planned in
[the endpoint platform plan](../design/endpoint-platform.md). The state directory
remains writable by the developer's user; its protection is the policy denying the
agent writes to it and approver signatures on grants and reconciliations.
