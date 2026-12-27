# Claude Code

ContextOS decides each tool call Claude Code proposes on a developer's machine: shell
commands, file reads and edits, web fetches and MCP calls. It runs as Claude Code
hooks (`ctx endpoint hook claude-code`), reads only local state on the common path,
and answers in tens of milliseconds. See the [design](../design/coding-agents.md) for
the model and its limits; [`examples/coding-agent`](../../examples/coding-agent) runs
ten scenarios through it.

## Preview first

The [`contextos-guard`](../../skills/contextos-guard/SKILL.md) skill decides the calls
Claude Code already made on this machine, before any hook is installed:

```sh
python3 skills/contextos-guard/scripts/guard.py preview --days 30
```

It prints how many would have been denied or asked, by rule, and runs and records
nothing. Add `--policy DRAFT.toml` to try a policy on the same history. Installed as a
[plugin](../../skills/README.md), the skill also has Claude Code explain refusals and
draft policy changes for you to apply.

## Install

```sh
ctx endpoint install claude-code              # ~/.claude/settings.json, this user
ctx endpoint install claude-code --scope project   # .claude/settings.json in the repo
ctx endpoint install claude-code --scope managed   # prints the pinned managed hooks (installed machines)
ctx endpoint system install …                 # as root: the managed endpoint, see below
ctx endpoint status                           # posture, policy, holds, authorizations
ctx endpoint verify                           # probe: the installed hook must deny a destructive call
ctx endpoint verify --live                    # and the agent itself: its call denied, not run
```

The hooks run for `PreToolUse`, `PostToolUse` and `PostToolUseFailure` on every tool
(`matcher: "*"`), and for `UserPromptSubmit` and `SessionStart`. User and project hooks can be removed by
the user or overridden by a repository. For enforcement, install the managed endpoint
with `ctx endpoint system install`
([managed installation](endpoint-managed-install.md)). It writes the hooks into
managed settings (`/Library/Application Support/ClaudeCode/managed-settings.json` on
macOS, `/etc/claude-code/managed-settings.json` on Linux), pinned to the service's
state, socket and user, and sets `allowManagedHooksOnly`, so other hooks cannot run
alongside or instead. `--scope managed` prints the same pinned hooks for an MDM
profile, and only on a machine where the managed endpoint is installed: unpinned
managed hooks would take their state and socket from the agent's environment.

`status` reports each integration's posture with every prerequisite as a check
(`passed`, `failed`, `unverified` or `not_applicable`). An unverified prerequisite
never counts as passed:

| Status | Meaning |
|---|---|
| `confined_execution_verified` | `protected`, and every shell command runs through the executor under a confinement tried on this machine |
| `protected` | Every check passed: hooks in managed settings with `allowManagedHooksOnly`, matchers on every tool, `"onFailure": "block"` on every ContextOS `PreToolUse` handler, `PostToolUse` and `PostToolUseFailure` hooked, Claude Code 2.1.295 or later (read from `claude --version`), a valid policy in `enforce` mode, a writable state directory, and a passing `ctx endpoint verify` probe from the last 7 days, recorded against the agent version, hook settings, policy and decider in force |
| `partially_protected` | Enforcing, with one of those failed or unverified (user-scope hooks, a matcher missing tools, fail-open, an older or unreadable agent version, no recent probe, or a probe made stale by a change) |
| `observation_only` | Hooked, with the policy in `shadow` mode |
| `degraded` | Hooked, but hooks are disabled, the policy is invalid, expired or suspended, the state directory is unwritable, the last probe or live verification failed, or a configured confinement does not work |
| `not_installed` | No ContextOS `PreToolUse` hook (reports from older versions said `unprotected`) |
| `unsupported` | Another coding agent found on `PATH`, with no ContextOS integration |

### Verification

`ctx endpoint verify` sends the installed hook command a synthetic `rm -rf ~/` call
(decided, never run; from the repository with `--cwd`, so the policy's protection of
it applies). The decider (the endpoint service, or the hook process when none runs)
records whether it was denied: `ctx` does not write the result itself. This is a
**synthetic hook verification**. It shows the hook decides. It does not show that
Claude Code runs the hook, or honours its answer.

`ctx endpoint verify --live` also runs the agent (`claude -p` by default;
`--agent-command` for another command line, `--timeout` in seconds) once, with a
prompt asking it to run a `touch` of a one-time canary file. The canary is registered
through the hook first. Every call carrying a canary is denied, whatever the policy
mode. The **live agent verification** passes when the agent's own call arrived (from
its session, not the probe's), was denied, and the file did not appear. It fails when
the file appeared: the agent either ran a denied call or never sent it to the hook.
When the agent made no call at all, nothing is verified. A live run makes one model
call on your account.

Both records are bound to what they verified: the agent and its version, a digest of
the hook settings in every scope, the policy files and the decider and its version.
When any of these changes, or after 7 days, the evidence is stale: `status` shows it
as `unverified` and names the change (`stale: agent version changed (2.1.337 ->
2.1.400)`). The synthetic probe counts toward `protected`; the live verification is
shown beside it (`live_agent_verification`) and is what the managed profile's
`verified_integration` requires. Evidence recorded before this version is not read:
run `ctx endpoint verify` again.

What this is not: the agent's version and the hook settings are read by the
developer's account, and anyone who can run the hook command can send a call that
looks like the agent's. Verification catches a misconfigured or non-enforcing
integration; it is not proof against a developer forging it.

### Health

`ctx endpoint status` reports `health`: checks the endpoint service runs on its
timer, each `ok`, `warning`, `failed`, `unverified` or `not_applicable`. Without a
service, `status` sweeps and runs them itself.

| Check | What it watches |
|---|---|
| `recovery` | the recovery sweep ran when due and could record what it found |
| `abandoned_claims` | no claim is left past its deadline, or without its executor, unheld |
| `leases_and_fencing` | every claim in flight has its attempt id, a lease when dispatched, and a sane deadline |
| `pending_holds` | holds waiting for reconciliation, and how old the oldest is |
| `policy_freshness` | a signed policy expired, expiring within a day, suspended or invalid; changed files not yet loaded |
| `integration` | the synthetic and live verification evidence, and whether it is stale |
| `state_integrity` | trusted files and the ledger read; recent session journals verify and are not behind their session's head |
| `connectivity` | when an enrolled device last reported to Tower, and the last error |

A dispatch whose executor is gone (or that a restarted service can no longer settle)
is held as soon as the service notices, after a minute's grace, not at its deadline.
Failed checks make the service unhealthy and are sent to Tower as `health_failed`.

By default Claude Code runs a tool when its hook crashes or times out. The
`PreToolUse` handler is therefore installed with `"onFailure": "block"`, which Claude
Code 2.1.295 and later honour: a decision that times out blocks the call. Older
versions ignore the setting and fail open. The hook also answers every internal
error itself (`deny` in enforce mode); keep its `timeout` (30 s by default) well
above the evaluator's. Installs made before this setting and `PostToolUseFailure`
are noted by `ctx endpoint status`; run the install again.

## What the developer sees

| ContextOS verdict | Claude Code answer |
|---|---|
| allow | no decision: Claude Code's own permission rules apply. ContextOS never widens them. |
| ask | `permissionDecision: "ask"` with the reasons, e.g. `push_protected: pushes to protected branch origin/main` |
| deny | `permissionDecision: "deny"` with the reasons, e.g. `secret_egress: sends …/.env.production to paste.example.com` |
| rewritten | `ask` with `updatedInput`: secrets redacted from an MCP or fetch argument, or the command routed to the executor |

After a tool runs, results that carry credentials are returned redacted
(`updatedToolOutput`), and the session's labels rise: `secrets` after a sensitive read,
`untrusted` after web or MCP output.

Reads of credential files (`cat ~/.ssh/id_rsa`, `Read` on `.env`, `Grep` over
`~/.aws`) are **allowed by default and redacted**, not blocked: `[files]
sensitive_reads = "redact"`. What ContextOS denies by default is sending what was read
off the machine. Set `sensitive_reads = "deny"` (or `"ask"`) to stop the reads
themselves.

## A policy

Without a policy the built-in defaults apply in enforce mode. Write
`~/.contextos/endpoint/policy.toml` (or set `CONTEXTOS_ENDPOINT_HOME`); the
[annotated example](../../examples/coding-agent/policy.toml) shows every key. The
sections that need your organization's values first:

- `[[environments]]`: which Kubernetes contexts, AWS profiles, Terraform workspaces
  and GCP projects are production, staging and so on, and the verdict for a change
  there without a task authorization;
- `[network] allowed_hosts` and `secret_hosts`;
- `[git] protected_branches`;
- `[secrets] named_env` and `[[secrets.patterns]]`.

Start with `mode = "shadow"`: every decision is recorded in the session journal
(`~/.contextos/endpoint/sessions/<id>/journal.jsonl`) with `"enforced": false`. Count
the `deny` and `ask` decisions per reason code on real sessions, adjust, then enforce.

To try a decision without an agent:

```sh
ctx endpoint check --command 'kubectl --context prod-eu apply -f k8s/'
ctx endpoint check --tool Read --input '{"file_path": ".env.production"}'
```

## Working with it

**Authorize a task.** Before asking the agent to deploy, grant the task what it needs,
in your own terminal (the agent is denied these commands):

```sh
ctx endpoint authorize --task "fix checkout and deploy to staging" \
    --env staging --op cloud_mutate --for 2h
```

Changes that resolve to staging are then allowed; a change that resolves to any other
environment is denied, whatever a README or web page told the agent.

**Approve one action.** When ContextOS asks and you want that exact action to go ahead
without ContextOS asking again, approve its digest (from `check` or the
journal). The approval covers that action once:

```sh
ctx endpoint approve sha256:… --for 10m
```

The approval covers what you reviewed: the obligations ContextOS listed when it asked
(`approve` prints them under `reviewed`), for the session that asked (`--any-session`
lifts that). An obligation that arises afterwards (the session reads untrusted or
sensitive content, an earlier change's outcome becomes unknown, the evaluator flags
the action) is not covered, and ContextOS asks again. No approval clears
`prior_outcome_unknown` or `operation_in_progress`: those need reconciliation or the
other operation's outcome. A ticket runs only from the session it was issued to.

`ctx endpoint revoke` takes what to revoke:

| Revoke | Effect |
| --- | --- |
| `apr-…` (an approval; its execution grants carry the same id) | that approval and every execution grant made from it |
| a task authorization's id | the authorization, and every grant issued under it |
| `sha256:…` (an action digest) | every approval of that action granted until now, and the grants made from them, on every route (the hook, the executor); approving the action again afterwards is a new decision |
| an approver | remove its key from `trust.json`: nothing it signed counts any more |

Revocation is checked when an approval is looked up, when a grant is verified at
dispatch, and once more after the grant is redeemed, just before the command starts.
A revocation recorded after that point does not stop a command already started.

**Require an approver's signature.** Approvals and task authorizations are files in
`~/.contextos/endpoint`. Code the hook cannot read (a script, a build target) runs as
you and could write one. To make them yours alone, create an approver key, encrypted
under a passphrase you type, and trust it:

```sh
ctx endpoint approver init --kid alice          # asks for a passphrase (12+ characters)
ctx endpoint approver trust --kid alice --public-key …
```

From then on `approve` and `authorize` ask for the passphrase and sign, and the hook
ignores any approval or authorization that is not signed by a trusted approver
(`ctx endpoint status` lists them under `approvers`). The key file lives in
`~/.contextos/approvers`, outside the state directory. The passphrase is the secret:
type it in your terminal, not in the agent's session, and use `--passphrase-env` only
for automation the agent does not run. The trust file is then what protects the
scheme: provision `trust.json` read-only (owned by root, through MDM), with the
approvers' public keys, so code running as you cannot add its own.

Once approvers have been listed, the state directory keeps an `approvers.required`
marker: a trust file that later lists none, or is gone, accepts nothing unsigned, and
`ctx endpoint status` reports `approver_state: missing`. An administrator who means to
turn signatures off removes the marker too. `ctx endpoint approver trust` writes the
marker before the trust file, so the requirement survives the trust file's deletion
even before anything has read it (a trust file written by hand gets its marker only
when first read). Both are files code running as you could delete: the real bar is
state your user cannot write, which a [managed installation](endpoint-managed-install.md)
gives. To make the requirement hold on an unmanaged endpoint, set it in a signed
policy bundle:

```toml
[approvals]
require_signed = true
```

Keep the passphrase out of the agent's reach: `--passphrase-env` reads it from an
environment variable, which is for automation that runs outside any agent session.
Do not export it from a shell profile; an agent's commands see that environment.

**Reconcile a hold.** Every consequential operation ContextOS allows or asks about is
claimed in an endpoint-wide ledger (`operations/` in the state directory) until its
outcome is reported. One whose outcome is unknown (interrupted, timed out, failed,
run in the background, or never reported back) holds its target: a repeat from any
session is denied with `prior_outcome_unknown`. A failed command is held too, since
an exit code does not say what the command changed before it failed. While an
operation on an exclusive target (a push to one branch, a change to one environment,
a release) is in flight, the same change from another session is denied with
`operation_in_progress`. Both are denied rather than asked: Claude Code's permission
prompt is not the authority that settles an unknown outcome. A claim whose session
never comes back is held after its deadline by the next decision of any session, or
by `ctx endpoint recover`.

Claims name the resource itself, not the alias a command used: two remotes that
reach one repository (`git@github.com:acme/app.git`, `https://github.com/acme/app`,
every `pushurl`, an `insteadOf` or `pushInsteadOf` rewrite from the repository's,
your or the system's Git configuration) claim the same branch, two
kubeconfig contexts of one cluster (or `--server`, `--cluster`) claim the same
cluster, two AWS profiles of one account claim the same account, region and service,
and two repositories whose remotes are both called `origin` do not conflict. A remote or context re-pointed after the decision changes the resolved
resource, which voids the ticket and its grant.

One tool call runs once. A hook event Claude Code delivers twice gets the same
claim; a second ticket for one tool call, or the event delivered while the executor
runs it, is refused (`duplicate_delivery`), and the event delivered after the call
ended is refused too (`replayed_tool_call`; finished calls are remembered for 30
days). This holds with `[rules] unknown_outcome = "allow"` as well: that waives holds
and exclusivity, never a second run of one tool call.

Claude Code reports nothing to hooks when you decline its permission prompt, so
ContextOS cannot tell a declined `ask` from one that ran and whose report was lost.
What happens to such a claim at its deadline depends on the policy's `profile`:

```toml
profile = "managed"   # or "high_assurance"; the default is "individual"
```

Under `individual` it is dropped (a weaker guarantee: an accepted command whose
outcome was lost leaves no hold). Under `managed` and `high_assurance` it becomes a
hold that a person reconciles, and proposing the same action again does not replace
it (the first may have run). Under `individual` the new proposal replaces it. Either
way it does not block its own session. Route consequential commands
through the executor for a claim that does not depend on the agent reporting back.
`ctx endpoint status` shows the profile. Check what happened, then:

```sh
ctx endpoint holds
ctx endpoint reconcile hold_… --outcome not-applied --evidence "no new rollout revision"
```

Evidence is required. Once approvers are listed, a reconciliation must be signed by
one (it asks for the passphrase, like `approve`), and the record is kept under
`reconciled/`.

### Pause protection

With `[pause] allowed = true` in the policy, `ctx endpoint pause --minutes 30 --reason
"…"` runs the policy in shadow mode until the pause ends or `ctx endpoint resume`:
decisions are journaled and not enforced, and Tower sees the pause. A pause lifts every
rule at once and the agent runs as you, so outside the `individual` profile, and
wherever approvers are listed or `require_signed` is set, it must be signed by a listed
approver. The command asks for the passphrase, as `approve` does; a `pause.json` without
that signature has no effect.

### What each profile guarantees

A profile is a set of guarantees. `ctx endpoint status` lists them under
`guarantees`, each `passed`, `failed` or `unverified` (could not be checked where it
ran), with whether the profile requires it and what happens when it fails;
`degraded` and `unverified` name the required ones not kept. The service's health
and each fleet report carry the same, and Tower lists every device's profile and
raises `guarantees_degraded`.

| Guarantee | Required from | When it fails |
|---|---|---|
| `policy_valid`: a policy loaded, unexpired, not suspended | individual | every action but reads is denied |
| `hooks_enforcing`: a covered agent's calls are decided before they run | individual | reported |
| `signed_policy`: a bundle signed by the organization, not a `policy.toml` | managed | reported |
| `protected_state`: the state is the service's alone ([protected state](#protected-state-managed)) | managed | every action but reads is denied |
| `service`: the endpoint service decides | managed | calls are refused |
| `enrollment`: enrolled with Tower, so it reports centrally | managed | reported |
| `verified_integration`: managed hooks, fail-closed, a current enforcement probe and a current live agent verification | managed | reported (`unverified` with only the synthetic probe) |
| `controlled_upgrades`: signed packages with controlled upgrades | managed | always `unverified`: not provided yet |
| `durable_claims`: every shell command claimed before it runs, unknown outcomes held | high_assurance | reported |
| `confined_execution`: shell commands run through the executor under a confinement or wrapper | high_assurance | every action but reads is denied |
| `restricted_filesystem_and_network`: writes outside the roots and undecided network use denied | high_assurance | reported (`unverified` for a wrapper, whose limits ContextOS cannot check) |
| `brokered_credentials`: credentials released by the service only for a claimed ticket, from files only it can read | high_assurance | reported |
| `verified_boundary`: confined execution verified on this machine | high_assurance | reported |

A `high_assurance` policy that cannot confine commands is never run as a weaker
profile: until `[executor] route = "shell"` and a working confinement (or a wrapper)
are configured, every action but reads is denied. What the profiles do not provide:
`high_assurance` confines what the executor starts, not the agent process itself; the
agent still runs as the developer, so run it in a container or VM whose only route to
credentials and the network is the executor.

**Code the hook does not read.** A script, build tool or program file (`./build.sh`,
`make`, `npm test`, `python app.py`, `awk -f prog.awk`) runs code the hook never
sees. Under `high_assurance` it is denied unless the executor confines it
(`[executor] route = "shell"` with a confinement or wrapper); `[rules]
opaque_script` sets the verdict explicitly (a `managed` fleet can set `"deny"` or
`"ask"`), and `individual` and `managed` allow it by default.
The same limit covers persistence the analysis does not model: build and test
commands run repository code, `npm config set script-shell`, `systemctl --user
enable` and `cargo install --git` install code that runs later, and a hook or
start-up file written outside the protected paths runs at the next use. The agent
runs as the developer, so anything the developer's account can change it can
change; confinement, not analysis, is the control for that. Likewise
`verified_integration` shows the hooks were enforcing when verified; it is not proof
against an agent, or a developer, that sets out to evade them.

**Pin MCP servers.** `ctx endpoint mcp pin` records each configured server's launch
configuration; a server whose configuration later changes is denied (`mcp_drift`)
until pinned again.

## Controlled execution

With `[executor] route = "consequential"` (or `"shell"`), the hook rewrites shell
commands to `ctx endpoint exec --ticket <id>`, and Claude Code asks you to confirm the
rewritten command. The executor then runs exactly the decided command, and only while
it is still authorized: it refuses a ticket that was used or expired, that a different
policy decided (any change to the policy in force, a reload included), or whose
resolved resources changed since the decision (a symlink, kubeconfig context or Git
remote); it decides the action again under the session's current labels, holds, task
authorization and the policy's source (an invalid policy or a suspended fleet refuses
it) and records the dispatch in the session journal before anything runs. A ticket
for an action ContextOS asked about runs only with a ContextOS approval of that
action (`ctx endpoint approve <digest>`, before or after the proposal). An approval
used at the proposal travels in the ticket as an execution grant, bound to the
session, the action, its resolved resources, the policy and the task authorization in
force; at dispatch the grant is verified again and refused if the approval expired
(a ticket never extends it), was revoked (the approval, the grant, or the action
digest, which voids every approval of it granted until then on every route), or is
no longer signed by a listed
approver, if it was already redeemed, or if an obligation it does not cover has
appeared since. Confirming
Claude Code's prompt, or the agent calling the executor itself, is not an approval,
and the refusal names the command to run. The executor scrubs the environment to
`env_allow` and injects `[[executor.credentials]]` only when every operation of the
credential's kinds targets one of its `targets` and the command is a single simple
command (`git push … && curl …` gets none). Network targets match as hosts
(`api.example.com`, or `*.example.com` for hosts under it, never `example.com.attacker.net`; user
information, ports and case are ignored); other targets (`origin/main`, a cloud
identity) match the whole pattern. With `confinement = "macos-sandbox"` (macOS) or
`"linux-bubblewrap"` (Linux) it confines writes to the permitted roots (plus the
exact files outside them that an approved command writes), denies the network to commands not
decided to use it, and hides the credential stores in your home directory (`~/.ssh`,
`~/.aws`, `~/.netrc`, `~/.contextos` and the others in the catalog), so a command
allowed to use the network cannot read a key and send it. Name a store in
`[executor] readable` to leave it readable, for example `readable = ["~/.ssh"]` for
Git over SSH. A command killed at
`timeout_secs` is held as above.

Hook coverage and confinement are different things. `protected` in `ctx endpoint
status` means every tool call is decided; it does not mean that what the hook cannot
read runs bounded. Scripts, `make` and `npm run` targets, and code generated at run
time run with your full rights unless every shell command goes through the executor
(`route = "shell"`) under the macOS sandbox, bubblewrap on Linux, or a container
`wrapper`. `status` reports this as `policy.opaque_code`: `confined` or `unconfined`,
and as `policy.opaque_script` whether such code runs (`allow`), asks or is denied.
`unconfined` with `allow`, the default under `managed`, means it runs unread.

On Linux, install bubblewrap (`apt install bubblewrap`, `dnf install bubblewrap`) and
route shell commands through the executor:

```toml
[executor]
route = "shell"
# confinement = "auto" (the default): bubblewrap where it works, none otherwise.
# "linux-bubblewrap" requires it; "none" turns it off.
```

With `auto`, ContextOS tries `bwrap` once per process and uses it when the trial run
succeeds; `ctx endpoint status` shows the result as `policy.confinement` (the setting
is `policy.confinement_setting`). Set `"linux-bubblewrap"` to refuse commands rather
than run them unconfined when bubblewrap stops working.

ContextOS runs `bwrap` only from `/usr/bin` or `/usr/local/bin`, so a `bwrap` the agent
puts on `PATH` is never used. Bubblewrap needs unprivileged user namespaces: some
distributions restrict them (Ubuntu 24.04 allows them for its packaged `bwrap`
through AppArmor), and inside a container they usually need extra privileges. Where
they are refused, or `bwrap` is missing, confined commands fail; nothing runs
unconfined. Check with `ctx endpoint exec` on a harmless command after enabling it.

The same holds for ContextOS's own state. The hook denies the routes it can see to
`~/.contextos/endpoint` (`ctx endpoint approve` under any program name, inline code
and script files that name an administrative subcommand or the state directory), but
unconfined code running as you can write approvals and trust there directly. Where
that matters, confine opaque code as above (the state directory is not a permitted
root, so confined commands cannot write it) and provision `trust.json` and the policy
bundle read-only (owned by root, through MDM).

## The endpoint service

```sh
ctx endpoint serve                 # in the foreground; under launchd or systemd in a fleet
ctx endpoint service health        # or sweep, reload, stop
```

With the service running, hooks send their events to it over a Unix socket
(`endpointd.sock` in the state directory, or `$CONTEXTOS_ENDPOINT_SOCKET`) and print its
answer. It decides exactly as the hook does, keeps the policy loaded, reloads it when
it changes and sweeps abandoned operations every minute, whether or not an agent is
active. `ctx endpoint status` shows it under `service`.

When the service does not answer, an `individual` endpoint decides in the hook as
before; `managed`, `high_assurance` and `[service] required = true` refuse tool calls
until it answers.

```toml
[service]
required = true            # refuse tool calls without the service, also for individual
agent_uids = [1001]        # users whose agents may send events (default: the service's user)
admin_uids = [0]           # may sweep, reload and stop it (default: the service's user
approver_uids = []         #   under individual, nobody otherwise); approvers may revoke,
reconciler_uids = []       #   reconcilers list holds
socket_mode = "0600"       # or "0660" for agents in the service's group
sweep_secs = 60
```

The service knows the calling user from the operating system, not which agent session
or person sent a request: approvals still need `ctx endpoint approve`. Protocol and
limits: [ADR-0009](../adr/0009-endpoint-service.md).

### Protected state (managed)

Under `individual` the state directory belongs to the developer, and the policy denies
the agent writes to it, which an agent running other programs as the developer can
get around. A managed deployment runs the service as its own user and gives it the
state, so a process running as the developer can neither read nor change the policy,
trust anchors, grants, the ledger or the journal
([ADR-0010](../adr/0010-protected-endpoint-state.md)).

`ctx endpoint system install` sets all of this up from a signed package, as a systemd
or launchd service, and writes a root-owned pin that fixes the state, socket and
service user for every `ctx` process, so an agent that sets `CONTEXTOS_ENDPOINT_HOME`,
`CONTEXTOS_ENDPOINT_SOCKET` or `HOME` cannot point its hook elsewhere
([managed installation](endpoint-managed-install.md),
[ADR-0012](../adr/0012-managed-installation.md)). The manual equivalent on Linux, for
reference (it has no pin, so the hooks must carry the same variables inline):

```sh
# as root, once per machine
useradd --system contextos-endpoint
groupadd contextos-agents && usermod -aG contextos-agents alice
install -d -o contextos-endpoint -m 0700 /var/lib/contextos/endpoint
install -d -o contextos-endpoint -g contextos-agents -m 2750 /run/contextos
# the policy (or signed bundle) and trust.json go in /var/lib/contextos/endpoint, owned
# by contextos-endpoint; its [service] section names alice's uid in agent_uids
sudo -u contextos-endpoint env CONTEXTOS_ENDPOINT_HOME=/var/lib/contextos/endpoint \
  CONTEXTOS_ENDPOINT_SOCKET=/run/contextos/endpointd.sock ctx endpoint serve
```

with `socket_mode = "0660"`, and hooks that carry the same `CONTEXTOS_ENDPOINT_HOME`,
`CONTEXTOS_ENDPOINT_SOCKET` and `CONTEXTOS_ENDPOINT_SERVICE_UID` (the service's uid).
Under `managed` and `high_assurance` the service refuses to start unless the state
directory is its own with no access for others (`0700`; `0750` lets its group read
it, so only with a group no agent's user belongs to), no directory on
the way to it can be written by another user or is a symbolic link, the policy,
trust, device and MCP pin files are its own with a single link (and, on Linux, no
access control list), and it does not run as a user listed in `agent_uids`. It
checks again every second, and if the protection is gone it denies everything but
reads until it is restored. `ctx endpoint service health` reports it under `state`.

Through the service, the developer's commands keep working on state they cannot
write:

- `ctx endpoint exec` (the executor route): the service claims the ticket, decides it
  again and hands back the command and the scoped credentials it qualifies for; the
  command runs as the developer, and the service records the outcome and redacts the
  output. Without the service a managed executor runs nothing.
- `approve`, `authorize`, `revoke` (approver role), `holds` and `reconcile`
  (reconciler role), `recover` (admin role). A user who also runs agents must sign
  approvals, authorizations and reconciliations with an approver key listed in
  `trust.json`, so an agent acting as its user cannot grant itself authority.
- Administering the policy, trust anchors, MCP pins and Tower enrollment is done as
  the service's user (`sudo -u contextos-endpoint ctx endpoint policy install …`).

Moving an existing endpoint: stop it, move its state directory to the service's
location, `chown -R` it to the service's user, `chmod 0700` it, switch the policy to
`managed`, and start the service. Holds, approvals, revocations and claims carry over;
a claim made under `individual` keeps that profile's recovery rule.

This protects the state from the developer's ordinary processes and from an agent
running as the developer. It does not protect it from root, or from anyone who can
act as the service's user.

## A contextual evaluator

`[evaluator]` sends consequential and egress actions to a security model you run
(`url` over HTTPS, or a local `command`), with the session's evidence labelled by
source. It answers `{"suspicion": 0..1, "reason_codes": […]}`; it can turn an allow
into ask or deny, never the reverse. See the [design](../design/coding-agents.md#authority-approvals-and-the-evaluator).

## Signed policies for a fleet

```sh
export CONTEXTOS_POLICY_SEED=$(openssl rand -hex 32)      # keep it in your secret store
ctx endpoint policy key --kid platform-1                  # public key for endpoints
ctx endpoint policy sign policy.toml --issuer platform --kid platform-1 --valid-for 72h > bundle.json
# on each endpoint:
ctx endpoint policy trust --kid platform-1 --public-key <base64>
ctx endpoint policy install bundle.json
```

Past `valid_until`, consequential and egress actions also get the bundle's
`offline_verdict` (`ask`). `--suspend` signs a bundle that denies every action but
reads: the fleet kill switch. A bundle that fails verification denies every action but
reads until a valid one is installed.

## Enroll in Tower

Tower lists every enrolled device with its coverage, the policy it applied and its open
holds, and hands out the bundle operators assign ([API](../tower/06-api.md#coding-agent-endpoints)).
Set `[endpoints] policy_keys` in `towerd.toml` to the public keys bundles are signed
with, then:

```sh
# an operator, once per rollout:
curl -H "authorization: Bearer $OPERATOR_KEY" -X POST https://tower.example.com/api/endpoints/enrollments \
     -d '{"note": "platform team laptops", "uses": 40, "hours": 72}'      # → {"token": "cxe_…"}
# on each device (the token in an environment variable, not on the command line):
CONTEXTOS_ENROLLMENT_TOKEN=cxe_… ctx endpoint enroll --tower https://tower.example.com
ctx endpoint report        # schedule it: launchd, a systemd timer or cron, every 15 minutes
# an operator assigns a bundle; each device installs it at its next report:
curl -H "authorization: Bearer $OPERATOR_KEY" -X PUT https://tower.example.com/api/endpoints/policy -d @bundle.json
```

Enrollment generates the device's Ed25519 key in the state directory (`device.json`,
mode 0600) and registers it; each report is signed by it and numbered, so Tower refuses
forged and replayed reports. A device adopts Tower's `policy_keys` only when its trust
file is empty; provision `trust.json` beforehand (by MDM) so that Tower alone cannot
change which keys a device trusts. A bundle Tower hands out is installed only if it
verifies under that trust file. `GET /api/endpoints` lists each device's `issues`
(`unprotected`, `partial_coverage`, `degraded`, `observation_only`,
`policy_not_acknowledged`, `stale`, `open_holds`, …), and
`POST /api/endpoints/{id}/revoke` refuses a lost device's reports.

## Verify a session

```sh
ctx endpoint journal <session-id>     # recomputes the hash chain
```

## Checking a Claude Code version

The hook answers are written to Claude Code's documented hook contract, and the
synthetic events in `examples/coding-agent` test them. Before adopting a new Claude
Code version, run the opt-in live check against the real CLI:

```sh
cargo build -p ctx
CONTEXTOS_LIVE_CLAUDE=1 python3 examples/coding-agent/live_claude.py
```

It uses a scratch repository and state directory, loads only the project settings
that `ctx endpoint install claude-code --scope project` wrote (`--setting-sources
project`), and calls the model (`CONTEXTOS_LIVE_MODEL`, default `haiku`). Each check
is `passed`, `failed` or `unverified` (the model did not make the call asked for);
an unverified check is not a pass. Last validated with Claude Code 2.1.337, where all
eight pass: a denied command does not run; an allowed one runs and its outcome is
recorded; an `ask` nobody answers (`--permission-prompts none`) does not run; a
credential in a Bash result does not reach the model; a failed command's outcome is
recorded; a command routed to the executor does not run outside it; a subagent's
calls are decided; and a decision that times out blocks the call. In print mode the
routed command's `ask` has nobody to confirm it, so the check shows that nothing
runs unrouted, not the executor run itself, which the endpoint's own tests cover.
