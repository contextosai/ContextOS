# ContextOS

[![CI](https://github.com/contextosai/ContextOS/actions/workflows/ci.yml/badge.svg)](https://github.com/contextosai/ContextOS/actions/workflows/ci.yml)
[![License: Apache-2.0](https://img.shields.io/badge/license-Apache--2.0-blue.svg)](LICENSE)

**Enforce business rules before AI agents act.**

[ContextOS](https://contextosai.com/) lets each team choose its own models,
frameworks, and tools while your organization controls what agents can do.
It's open source and self-hosted. You keep your identity provider, approval
services, and signing keys.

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

[Quickstart](#quickstart) · [Connect an agent](#connect-an-agent) · [Deployment](#deploy-across-teams) · [Guide](docs/GUIDE.md) · [Releases](https://github.com/contextosai/ContextOS/releases)

> **Alpha** · The current release is [v0.1.0-alpha.31](docs/releases/v0.1.0-alpha.31.md).
> APIs and storage formats can change. Review the [changelog](CHANGELOG.md)
> and [security policy](SECURITY.md) before deploying.

## Where it applies

| Team | What the agent is asked to do | A rule the team can enforce |
|---|---|---|
| Cloud & SRE | Deploy a service | Keep staging changes [out of production](docs/GUIDE.md#effects-aimed-at-another-environment) and enforce [change freezes](docs/GUIDE.md#change-freezes-and-out-of-hours-windows). |
| Finance & procurement | Place orders in an ERP system | Enforce [one project budget](docs/SHARED_GUARANTEES.md) across concurrent agents and purchasing tools. |
| Privacy & compliance | Share regulated records with a vendor | Restrict which tools, vendors, and regions can receive [classified data](docs/GUIDE.md#regulated-data-categories-and-where-they-may-go). |
| Software engineering | Delegate changes to coding agents | [Limit each agent's permissions](docs/GUIDE.md#delegating-to-child-runs-subagent-lanes) and [cap model usage](docs/GUIDE.md#usage-ceilings-across-runs). |
| HR & IT | Set up a new employee | Grant access only to the [groups named in the request](docs/GUIDE.md#bind-the-run-to-what-the-principal-asked). |
| Sales & customer success | Send a proposal | Require [fresh approval](docs/GUIDE.md#4-integrate-your-services) if the agent changes the recipient or quoted price. |
| Operations & logistics | Book a shipment | [Detect duplicate requests](docs/GUIDE.md#the-same-request-from-another-run) and check the carrier's records after a timeout. |

Configure these policies for your own tools with the [control templates](deploy/profiles/controls/README.md)
and [workload guides](docs/USE_CASES.md).

## Quickstart

**One request, four departments.** HR asks an agent to set up a new designer.
IT can grant team access immediately. Procurement needs Finance to approve
the laptop order.

The demo runs the real gateway locally with a scripted agent, simulated
business systems, and a simulated reviewer. No model key or company account
is required.

Use Bash and Python 3.9+ on macOS with Apple silicon or Linux on x86-64 or ARM64
with glibc 2.28+. A source checkout uses [the pinned Rust toolchain](rust-toolchain.toml).
The first build takes a few minutes.

```sh
git clone https://github.com/contextosai/ContextOS.git
cd ContextOS
./examples/onboarding/run.sh
```

Watch what happens when the agent changes the group or the laptop model.

```text
ALLOWED   Added emp_42 to design.
BLOCKED   payroll-admins is outside the HR request.
PAUSED    The standard laptop needs Finance approval.
PAUSED    Switching to the premium model needs a new approval.
ALLOWED   Procurement received the approved standard laptop order.
BLOCKED   A second run tried to add the same membership.
```

**Only two calls reach the tools.** The script checks the arguments received
by the directory and Procurement, stops the gateway, and verifies the signed
audit trail offline. Follow the [walkthrough](examples/onboarding/README.md)
to inspect the rules and the receipt in `receipts/onboarding/`.

**Without Rust** · If your [verified release archive](docs/VERIFY_RELEASE.md)
includes `examples/onboarding`, run `./examples/onboarding/run.sh` from the
unpacked directory.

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
