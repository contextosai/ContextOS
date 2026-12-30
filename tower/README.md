# ContextOS Tower

The organisation's governance plane over its AI agents: know which agents exist and
who owns them, what each can do, which controls that requires and where they are
missing, what is going wrong, and prove it. This directory is the web UI; the service
is [`towerd`](../crates/towerd). Developer documentation, from architecture to a
step-by-step guide, is in [docs/tower](../docs/tower/README.md).

**Why "Tower".** ContextOS describes agent work in five planes. A control tower sees
everything in flight, clears or holds it, and can stop it, without flying the aircraft.
Tower does the same for an organisation's agents: every decision about an effect is
still made by the runtime it passes through; Tower governs the fleet.

## Who it is for

| Person | Starts at | What they get |
|---|---|---|
| Head of AI risk, CISO | **Overview**, **Spend** | Ownership and review coverage, critical findings, exposed agents, required controls and measured model spend by agent, team and model |
| Endpoint operator | **Endpoint policies**, **Rollouts** | Guided policy drafting, proposed changes from findings and activity, version history, external signing and staged release |
| Agent owner | **Agents → their agent** | What the agent can do and the risk of each capability, the controls it needs and where they are missing, findings with fixes, declaration, waiver requests, its model spend |
| Risk reviewer | **Inbox**, **Agents → Review**, **Guardrails**, **Waivers** | Every runtime's escalations in one queue, oldest first, resolved by someone who neither declared nor owns the agent; intake review (with an AI draft), organisation guardrails written in plain language and checked against the real inventory, waiver decisions |
| On-call operator | **Activity**, **Cases**, **Inbox**, **Revocations**, **Runtimes** | Anomalies against each agent's own baseline with AI briefings, incident cases with an AI investigation to check and act on, hand-offs waiting on a person, the fleet kill switch, what is switched off everywhere (who, when, why, which agents it stops) and the two-person restore |
| Auditor | **Journal** | Every governance decision in a signed chain that verifies offline |
| Anyone | **Ask Tower** | Questions in plain language, answered from read-only tools with citations Tower checks |

## How it stays trustworthy

- **Evidence, not assertion.** `towerd` verifies every runtime audit entry before
  using it and records its own decisions in a signed journal (`ctx audit-verify`).
- **Required controls come from what an agent can do** (the ActionRisk of its
  capabilities), never from what its owner declares; risk is never collapsed into one
  score.
- **Separation of duties, enforced by the server.** Owners cannot review their own
  agents; guardrails are activated and waivers decided by someone other than their
  author.
- **AI advises, people decide.** Claude drafts and explains; nothing it returns changes
  anything until a person with the right role acts. Every use is journalled.
- **Browser hardening.** Same-origin scripts, styles and connections only, no inline
  script, no framing; the key lives in the tab's session storage and is sent only as
  an `Authorization` header. Four direct runtime dependencies (React, React DOM, React
  Router, TanStack Query), pinned and audited in CI.

## Run it

```sh
./examples/tower/run.sh --serve     # a runtime with governed agents, and towerd over it
```

Open `http://127.0.0.1:8090/tower/` and sign in with a development key from
`examples/tower/towerd.toml`. Try `oncall` for endpoint policies or `risk-b` for
both policy and guardrail drafting. Use these published keys only in the demo.

## Author an endpoint policy

1. Open **Endpoint policies → New policy**. Give the policy a name, such as
   `engineering-devices`. Choose a template or start from the latest version of
   an existing draft. New policies start in managed shadow mode, which records
   what would happen without enforcing the decisions.
2. Choose **Open guided editor** to set controls directly. With intelligence
   enabled, try “Block pushes to protected branches and ask before publishing
   packages. Keep shadow mode.” Choose **Generate proposal**, inspect the
   proposed changes and apply, refine or discard them. For custom paths and
   host lists, edit the TOML in the editor.
3. Choose **Review draft**. Check the effective values, warnings about weaker
   controls and source comparison. The 30-day counts show past notable calls
   associated with a control. A partial scan or unavailable history limits
   that evidence. These counts cannot predict what a new rule will block.
4. **Save draft** creates a version. If another operator saved first, download
   your candidate before leaving the editor and reconcile it with the latest
   version. Saving leaves devices unchanged.
5. **Download TOML** and give the file and digest to the key holder. The
   version's **How to sign this version** panel provides the exact command.
   Keep `CONTEXTOS_POLICY_SEED` on the signing machine. Tower needs the public
   key under `[endpoints] policy_keys` to verify the returned JSON bundle.
6. Choose **Upload signed bundle**, then **Releases → Plan rollout**. Configure
   `[endpoints] require_rollout = true` to require review before deployment.
   See [policy rollouts](../docs/tower/10-policy-rollouts.md) for prerequisites.

Organisation guardrails raise findings on the agent inventory. A risk reviewer
can open **Guardrails → New guardrail**, draft a rule, check which agents it
flags and save it. A different reviewer must activate it.

## Enable AI assistance

Templates, guided editing, validation and review work with the default
`provider = "off"`. To enable assistance, update the existing section in the
`towerd` configuration and supply the secret through the service environment.

```toml
[intelligence]
provider = "anthropic"
api_key_env = "ANTHROPIC_API_KEY"
```

Set `model` in this section if you need to select a model enabled for your
account. It must support structured output. Restart `towerd`. This also enables
the other [intelligence features](../docs/tower/05-intelligence.md).

The endpoint assistant sends your request, the available controls and their
current choices, and aggregate activity counts to the provider. Keep secrets
out of the request. Tower builds the candidate locally and checks it with the
endpoint parser. The model has no save, signing or deployment tools.

## Develop

From `tower/`, run the following commands. Restart `towerd` after rebuilding
to serve the updated assets.

```sh
npm ci
TOWER_URL=http://127.0.0.1:8090 npm run dev   # hot reload; proxies /api to towerd
npm test && npm run typecheck && npm run build   # build writes dist/ for [tower] dir
```
