# ADR 0013. Reviewed endpoint policy rollouts

## Context

A policy signature identifies a trusted bundle. An organization also needs
a decision about when to deploy it, which machines will see it first, what
evidence permits wider deployment and what to restore if it fails.

## Decision

Use a single open rollout for the fleet default. Store the plan, history,
active pilot observations and assignments in the existing `endpoints`
collection. A change uses the existing compare-and-swap and signed journal
outbox. A deployment step updates the release history and assignments in the
same write. It never asks Tower to sign a policy.

A canonical `contextos.endpoint.rollout.v1` digest binds the release and
prior default, sorted pilot IDs, rollout kind, uploader, holdback rule,
observation window, protection requirement and maximum reporting gap.
The fleet scope means all present and future followers of the default.
Reviewers see current counts. The signed request records the counts observed
when it was prepared. Counts can change as people enroll and retire devices.

The risk reviewer must differ from the requester and uploader. Operators
start and promote explicitly. Promotion rechecks the active rollout, release
trust, scope and pilot evidence inside the registry change. Each observation
belongs to one pilot. A newer durable status that has not yet reached the
registry prevents promotion when detected. The registry commit orders
concurrent decisions and pilot observations. Status documents and network
delivery are separate. A report still in flight may arrive after a decision.

A pilot uses temporary device assignments only for existing fleet followers.
Withdrawal drops these assignments. Promotion sets the default and clears
them together. A later rollback requires the same rollout to own the default
and a valid, trusted baseline. Initial deployment and signed suspension go
straight to the fleet after review and require a new change to replace them.

The full endpoint registry shares a single revision with the journal
outbox. Its storage encoding allows 16 MiB and 500,000 JSON values to
accommodate thousands of independently validated records. This exception
only applies to the Tower endpoint registry key. The UTF-16 string,
depth, reserved key and numeric rules remain unchanged. The pending
entry is checked separately against ordinary canonical limits. Policy,
report, plan and journal digests continue to use those ordinary limits.
No schema change or re-encoding of existing records is required.

## Consequences

One open request avoids competing owners of the default. A pilot is bounded
at 200 devices. The working history keeps up to 50 records and the signed
journal retains the events. The shared registry is a serialization point,
including for pilot reports. There is no distributed transaction with the
laptops and no automatic advance. Review enforcement is opt-in across all
replicas. See the [operator guide](../tower/10-policy-rollouts.md) for the
migration, trust assumptions and failure paths.
