# ADR-0008: Operation attempts, resource identity and ambiguous prompts

Status: implemented in the coding-agent endpoint (v0.1.0-alpha.27).
Date: 2026-12-06.

## Context

A review of the operation ledger introduced in [ADR-0007](0007-endpoint-authority-at-dispatch.md)
found four failing probes:

1. The same tool event delivered again issued another ticket, and that ticket claimed
   the operation already running: a claim was written over the running one.
2. Two Git remotes of one repository (`origin`, `backup`) claimed the same branch
   independently: claims named `remote/branch`. For the same reason, two unrelated
   repositories whose remotes are both called `origin` blocked each other.
3. Revoking an action digest did not void an unused approval of it on the hook route;
   only `ctx endpoint revoke`, not the store, removed it.
4. An asked claim with no reported outcome was dropped at its deadline. Claude Code
   sends hooks no event when a person declines its permission prompt
   ([hooks reference](https://code.claude.com/docs/en/hooks): `PermissionDenied` covers
   only the auto-mode classifier, and `PermissionRequest` carries no `tool_use_id`), so
   a missing report cannot establish that nothing ran.

## Decision

**Attempts and generations.** A tool call is one logical operation, identified by
session and tool call. Every claim of it is an attempt with a fresh id; the hook's
claim is generation 0 and the executor taking it over for dispatch is the next. Under
the ledger's lock a claim for an already-claimed tool call is:

| Existing claim | New claim | Result |
| --- | --- | --- |
| hook, same action | hook | the existing claim stands (the event delivered again) |
| hook, same action | executor | takeover, next generation |
| executor, or another action | any | refused, `duplicate_delivery` |
| ended (terminal record) | any | refused, `replayed_tool_call` |

Settling, holding and naming a grant on a claim require the attempt id, so a refused
or stale attempt cannot end the one that runs. A ticket's attempt is set at dispatch
and never read from the ticket file. Settled, held, refused and dropped calls leave a
terminal record (`operations-ended/`), kept 30 days.

**Canonical resource identity.** An observed operation keeps its `target`, the label
policy matches, and gains an `identity` naming the resource whatever alias reached
it: `git:<host>/<path>#refs/heads/<branch>`, `k8s:<server>`,
`aws:<account>:<region>:<service>`. An identity that cannot be resolved names where it
came from (`git-unresolved:<repository>/<remote>#…`, `k8s-unresolved:<kubeconfig>#…`,
`aws-unresolved:<config>#…`) instead of a name another resource could share. The
ledger claims and holds identities; the identity is part of the resolution digest,
so a remote or context re-pointed after the decision voids the ticket and its grant.
Holds recorded by label before this change still match by label.

**One revocation rule.** `Store::approval_revoked`: an approval is revoked by its own
id, or by its action digest when it was granted at or before the digest's revocation
or is listed in it (a digest revocation lists every waiting or used approval of the
action by content, so one stamped ahead of the clock is caught; an unreadable
revocation record voids everything). Approval lookup (hook and
executor), grant verification and a last check after grant redemption all use it.
An approval granted after the revocation is a new decision and counts.

| Revoked | Voids |
| --- | --- |
| an approval (`apr-…`; its grants share the id) | it and every grant made from it |
| a task authorization | it and every grant issued under it |
| an action digest | every approval of the action granted until then, and their grants |
| an approver (removed from `trust.json`) | everything it signed, at the next check |

**Deployment profile.** The policy's `profile` (`individual`, the default; `managed`;
`high_assurance`) decides what an asked consequential claim becomes when nothing is
reported by its deadline: dropped under `individual` (a weaker guarantee, stated in
the documentation and `ctx endpoint status`), a hold otherwise. A report arriving
after the hold does not release it.

## Consequences

- Duplicate delivery and replay are refused even when `[rules] unknown_outcome =
  "allow"` waives holds and exclusivity: a waived claim is still recorded.
- An event without a tool call id gets an id derived from its action; it leaves no
  terminal record, so an identical command later is a new call, and duplicates of
  such events cannot be told apart.
- Under `managed`, an asked claim is never superseded by the same proposal: each
  unanswered prompt becomes its own hold.
- Identity resolution follows every `pushurl`, `insteadOf` and `pushInsteadOf` (from
  the repository's, the user's and the system's Git configuration; not `include`,
  `GIT_CONFIG_*` or `git -c`),
  `kubectl --server`/`--cluster` and relative kubeconfig paths, and AWS access keys
  in the environment ahead of `AWS_PROFILE`. `host:path` and `ssh://host/path` name
  the same identity although Git resolves the first against the home directory: an
  over-match, so they conflict rather than miss each other.
- Until claims and holds from before this change have ended, they are matched by
  label, which shares one namespace across resource kinds: a context and a
  workspace both named `prod` block each other during the upgrade. Over-blocking
  only.
- With `AWS_ACCESS_KEY_ID` and `AWS_PROFILE` both set, the policy target is now
  `environment-credentials:<service>`, as the AWS CLI uses the keys: rules naming the
  profile no longer match such commands.
- Managed endpoints accumulate a hold for every declined prompt on a consequential
  command; routing consequential commands through the executor avoids prompts whose
  outcome cannot be known.
- Revocation is not atomic with process start: a revocation recorded after the last
  check does not stop a command already starting.
- Identities cover Git, Kubernetes and AWS. GCP projects are named by their id
  already; other providers fall back to their labels. File operations are not claimed
  in the ledger.
- `profile` is the first part of the deployment profiles planned in the
  [endpoint platform plan](../design/endpoint-platform.md); the rest (protected state,
  confinement requirements for `high_assurance`) comes with the endpoint service.
