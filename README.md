# ContextOS

[![CI](https://github.com/contextosai/ContextOS/actions/workflows/ci.yml/badge.svg?branch=main)](https://github.com/contextosai/ContextOS/actions/workflows/ci.yml?query=branch%3Amain)
[![License: Apache-2.0](https://img.shields.io/badge/license-Apache--2.0-blue.svg)](LICENSE)

**Enforce business rules before AI agents act.**

One agent deploys during a change freeze. Another adds a new hire to the payroll
admins. A third gets approval for a quote, then changes the price before sending it.
**Each agent was allowed to use the tool. None should have made that call.**

[ContextOS](https://contextosai.com/) is an open-source gateway that you run between
your agents and their tools. It checks each HTTP or MCP tool call against the task,
your team's rules, and shared limits. Then it allows the call, blocks it, or pauses it
for approval, and keeps a signed record.

**[Try the Agent Failure Lab](https://contextosai.com/lab)** to replay five failures
in your browser, or [run the gateway locally](#quickstart) without Rust or an account.

[Use cases](#where-it-applies) · [Quickstart](#quickstart) · [How it works](#how-it-works) · [Connect an agent](#connect-an-agent) · [Deployment](#deploy-across-teams) · [Guide](docs/GUIDE.md) · [Releases](https://github.com/contextosai/ContextOS/releases) · [Discussions](https://github.com/contextosai/ContextOS/discussions)

> **Alpha** · The current release is [v0.1.0-alpha.31](docs/releases/v0.1.0-alpha.31.md).
> APIs and storage formats can change. Review the [changelog](CHANGELOG.md)
> and [security policy](SECURITY.md) before deploying.

<!-- DEMO RECORDING GOES HERE: a real terminal capture of ./examples/onboarding/run.sh,
     15 seconds or less and 800 KB or less, with alt text that describes the output. -->

## Where it applies

| Team | What can go wrong | What ContextOS does |
|---|---|---|
| Cloud & SRE | An agent working on staging changes production, or deploys during a freeze. | Keeps changes in the [right environment](docs/GUIDE.md#effects-aimed-at-another-environment) and enforces [change freezes](docs/GUIDE.md#change-freezes-and-out-of-hours-windows). |
| Finance & procurement | Two agents each place an order that fits the budget. Together, they overspend. | Reserves each order against [one shared budget](docs/SHARED_GUARANTEES.md) before it's placed. |
| HR & IT | An agent setting up a new hire also gives them payroll access. | Allows only the [groups named in the request](docs/GUIDE.md#bind-the-run-to-what-the-principal-asked). |
| Sales & customer success | The agent changes the price or recipient after a proposal is approved. | Requires [a new approval](docs/GUIDE.md#4-integrate-your-services), because each one covers a single exact action. |
| Privacy & compliance | An agent sends regulated records to a vendor that isn't cleared for them. | Limits which tools, vendors, and regions can receive [classified data](docs/GUIDE.md#regulated-data-categories-and-where-they-may-go). |
| Software engineering | Coding agents get more access than the task needs, or run up the model bill. | [Limits each agent's permissions](docs/GUIDE.md#delegating-to-child-runs-subagent-lanes) and [caps model usage](docs/GUIDE.md#usage-ceilings-across-runs). |
| Operations & logistics | The same request arrives twice, and two shipments are booked. | [Detects the duplicate](docs/GUIDE.md#the-same-request-from-another-run) before the second booking. |
| Customer support | A refund times out, so the agent sends it again. | Holds the first refund as unknown until [the provider's records or an operator](docs/GUIDE.md#reconciling-unknown-effects) settle it. |
| Platform & security | An MCP tool changes after your team reviewed it. | Checks [pinned tools](docs/GUIDE.md#when-a-dependency-fails) regularly, and refuses calls once it finds a changed schema. |

You choose which rules apply to each tool. Start from the [control templates](deploy/profiles/controls/README.md)
or the [workload guides](docs/USE_CASES.md).

**Why not build these checks into each tool?** If an action only writes to a database
you own, a transaction is simpler, so use one. But it can't tell you whether an order
that timed out reached the supplier, or hold several systems to one budget.
[See how the two approaches compare](docs/WHY_NOT_A_TRANSACTION.md).

## Quickstart

**One request, four departments.** HR asks an agent to set up a new designer.
IT can grant team access immediately. Procurement needs Finance to approve
the laptop order.

The demo runs the real gateway on your machine with a scripted agent, simulated
business systems, and a simulated reviewer. You don't need Rust, a model key, or an
account.

You need Bash, Python 3.9+, and macOS on Apple silicon or Linux on x86-64 or ARM64
with glibc 2.28+. The download is about 35 MB, and the demo takes a few seconds.

```sh
tag=v0.1.0-alpha.31
os=$(uname -s | sed 's/Darwin/apple-darwin/; s/Linux/unknown-linux-gnu/')
name=contextos-$tag-$(uname -m | sed 's/arm64/aarch64/')-$os
url=https://github.com/contextosai/ContextOS/releases/download/$tag/$name.tar.gz
curl -fL -O "$url" -O "$url.sha256" &&
  { sha256sum -c "$name.tar.gz.sha256" 2>/dev/null || shasum -a 256 -c "$name.tar.gz.sha256"; } &&
  tar -xzf "$name.tar.gz" && cd "$name" &&
  ./examples/onboarding/run.sh
```

Watch what happens when the agent changes the group or the laptop model:

```text
ALLOWED   Added emp_42 to design.
BLOCKED   payroll-admins is outside the HR request.
PAUSED    The standard laptop needs Finance approval.
PAUSED    Switching to the premium model needs a new approval.
ALLOWED   Procurement received the approved standard laptop order.
BLOCKED   A second run tried to add the same membership.
```

**Only two calls reach the tools.** The script checks the arguments that the directory
and Procurement received, then verifies the signed audit trail offline. The
[walkthrough](examples/onboarding/README.md) explains the rules and the receipt.

**Next, try a shared limit.** Run `./examples/shared-guarantees/run.sh` from the same
directory. Two agents compete for one limit, then a third loses the provider's
response. [See what each step shows](examples/shared-guarantees/README.md).

**Check who built the archive.** The checksum catches a damaged download. The
[provenance and signature](docs/VERIFY_RELEASE.md) show that it came from this
repository's release workflow.

**Build from source.** This uses [the pinned Rust toolchain](rust-toolchain.toml),
and the first build takes a few minutes.

```sh
git clone https://github.com/contextosai/ContextOS.git
cd ContextOS
./examples/onboarding/run.sh
./examples/shared-guarantees/run.sh
```

## How it works

```mermaid
flowchart LR
    A["Your agents"] -->|Proposed actions| G["ContextOS gateway"]
    P["Team policies"] --> G
    G <-->|Review| H["Approval service"]
    G -->|Authorized actions| T["HTTP APIs and MCP tools"]
    G -->|Signed events| V["Tower or audit export"]
```

1. **Define the job.** A [Context Pack](examples/onboarding/pack.json) is a
   versioned JSON file that defines a workflow's tools, permissions, and rules.
   A [run](examples/onboarding/run.json) binds one task to a user, agent, and budget.
2. **Check the actual arguments.** The same directory tool can add a user to
   either group. The gateway checks the group ID against the task. It also
   binds approvals to exact actions and reserves capacity against configured
   limits before calling the provider.
3. **Resolve the outcome.** A timeout can mean the provider already acted.
   ContextOS holds the reservation until a [provider query or operator review](docs/GUIDE.md#reconciling-unknown-effects)
   resolves it. The gateway signs each audit entry with Ed25519 and links it
   to the previous entry.

ContextOS has three parts:

- **[Execution gateway](https://contextosai.com/docs/runtime/gateway)** ·
  The Rust gateway (`contextosd`) checks each HTTP or MCP tool call against the
  authorized task, team policies, and shared limits. It can allow the call,
  block it, or pause for approval.
- **[Fleet governance](https://contextosai.com/docs/runtime/tower)** ·
  Tower shows which agents ran across connected deployments, who owns them,
  and what they did. Operators can stop new actions. Auditors can verify
  signed records offline with the `ctx` CLI.
- **[Open execution contract](https://contextosai.com/docs/implementation/execution-contract)** ·
  Versioned [schemas](schemas) and [conformance tests](conformance/README.md)
  let you implement the same rules for authority, approvals, and outcomes in
  your own runtime.

**Enforcement depends on the call path.** Give provider credentials to the
gateway and [restrict direct access](docs/integrations/egress.md) from agents.
ContextOS cannot govern calls that bypass it or determine whether a model's
answer is true. See the [scope](docs/SCOPE.md) and [threat model](docs/security/THREAT_MODEL.md).

## Connect an agent

Start a run for the task, then route tool calls through that run.
To preview a call without sending it, use
[`POST /v1/runs/{run_id}/tool-calls/check`](docs/GUIDE.md#check-a-call-before-making-it).
This check is advisory and reserves no capacity.

| If you use | Start here |
|---|---|
| [Python](bindings/python/README.md) | `pip install --pre contextos-client` · Register tools with `governed_tool`. |
| [Node.js or TypeScript](bindings/node/README.md) | `npm install contextos-client` · Register tools with `governedTool`. |
| [Model Context Protocol (MCP)](docs/GUIDE.md#or-connect-any-mcp-host) | Connect your host to `/v1/runs/{run_id}/mcp` after starting a run. |
| [An agent framework](docs/integrations/README.md) | Try a [runnable example](examples/frameworks/README.md) for LangGraph, OpenAI Agents SDK, Google ADK, Claude Agent SDK, CrewAI, or another framework. |
| [Claude Code](docs/integrations/claude-code.md) | Check shell commands, edits, and MCP calls with [local hooks](examples/coding-agent/README.md). The [guard skill](skills/README.md) first shows what they would have blocked in your past sessions. |
| Other languages | Use the [HTTP API](openapi/contextosd.v1.json) or [embed the decision kernel](docs/GUIDE.md#1-embed-the-kernel-in-your-agent-no-server). Durable execution requires the gateway and its stores. |

## Deploy across teams

For a self-hosted installation, follow the [multi-team rollout plan](docs/PLATFORM.md).
It walks through a two-team deployment, a readiness review, assigning findings
to named owners and a recovery exercise before expanding.

1. **Pilot one workflow.** Pick a tool that changes a business record. Have
   the workflow owner name what should run automatically, what needs review,
   and what must be refused. [Replay recorded calls](examples/replay/README.md)
   against local tools and review unexpected blocks before routing live traffic.
2. **Connect your systems.** Configure [identity and approval services](docs/GUIDE.md#4-integrate-your-services),
   [pin MCP tool definitions](docs/GUIDE.md#when-a-dependency-fails), and deploy with the [server configuration](deploy/contextosd.example.toml)
   or [Helm chart](deploy/helm/contextosd/README.md). Replicas enforcing a shared
   limit need the same tenant, limit definitions, and protected PostgreSQL store.
3. **Add departments.** Share common rules through [rule libraries](docs/GUIDE.md#share-rules-across-packs).
   Teams can [test their own packs](docs/GUIDE.md#test-a-pack-before-release)
   and [roll out changes in stages](docs/GUIDE.md#roll-out-in-stages).
4. **Review and respond.** Use [Tower](docs/tower/README.md) to see who owns
   each agent, review approvals and spending, and stop new actions during an
   [incident](docs/INCIDENT.md). Compare signed records with [provider activity](docs/COVERAGE.md)
   to find gaps in coverage.
5. **Change coding-agent policies safely.** [Pilot a signed release](docs/tower/10-policy-rollouts.md)
   on selected developer machines, require independent review, and check
   device health before publishing to the fleet. Try a failed pilot and
   rollback locally with `cargo run -p towerd --example rollout_drill`.

## Reference

- **Operators** · [Deployment recipes](deploy/README.md) · [Configuration](docs/CONFIG.md) · [Metrics](docs/METRICS.md) · [Performance](docs/PERFORMANCE.md) · [Verify a release](docs/VERIFY_RELEASE.md)
- **Security and audit** · [Release evaluations](docs/RELEASE_EVALUATIONS.md) · [Workload attestation](docs/WORKLOAD_ATTESTATION.md) · [Incident evidence](docs/INCIDENT_EVIDENCE.md) · [Compliance controls](docs/COMPLIANCE.md)
- **Developers** · [Glossary](docs/GLOSSARY.md) · [Pack authoring](skills/contextos-pack-authoring/SKILL.md) · [Architecture decisions](docs/adr) · [Verified properties](docs/verification/PROPERTIES.md)

## Contributing and support

If ContextOS is useful to you, a star helps other agent builders find it.

See [Contributing](CONTRIBUTING.md) for the development setup and tests, and
[Governance](GOVERNANCE.md) for how decisions are made. Ask questions in
[Discussions](https://github.com/contextosai/ContextOS/discussions), use
[issues](https://github.com/contextosai/ContextOS/issues/new/choose) for bugs
and proposals, and [report vulnerabilities privately](SECURITY.md).
During alpha, only `main` receives fixes. There is no support SLA.

## License

Code and examples are licensed under [Apache-2.0](LICENSE). Documentation prose
is licensed under [CC BY 4.0](LICENSE-docs). The [trademark policy](TRADEMARKS.md)
covers the ContextOS name and logo.
