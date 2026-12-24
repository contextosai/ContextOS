# Operating ContextOS across teams

Use this plan for a self-hosted organisation with multiple gateway tenants.
One Tower serves teams with different access. Gateways continue to enforce
each tool call independently. The platform adds a rollout review, a remediation
queue and a journalled export. ContextOS remains in alpha.

## Rollout plan

| Stage | Responsible group | Evidence to collect before expanding |
|---|---|---|
| 1. Sandbox | Platform engineering | A governed call, a refusal, a verified chain and a finding assigned through Tower |
| 2. Two-team pilot | Identity and workflow owners | Each team sees only its sources. An unrestricted reviewer sees shared agents. Both teams can complete their review and incident flows. |
| 3. Operational acceptance | On-call and risk | A test alert arrives, two people exercise revocation and restore in staging, and a Tower restart preserves case links and ownership |
| 4. Recovery exercise | Database and platform owners | Restore to an isolated database, verify the signed journal, record time to catch up and compare against recovery objectives |
| 5. Expansion | Rollout owner | An organisation-wide assessment, documented decisions on advisories and measured capacity for the next teams |

### Try it locally

Run `./examples/tower/run.sh --serve` from a checkout. Sign in to
[Tower](http://127.0.0.1:8090/tower/) as the demo reviewer `risk-b` using the
published development key in [the example](../examples/tower/towerd.toml).
Open **Rollout readiness → Unassigned findings**, assign a finding to yourself
with a reason, select **Mine**, then open an incident and inspect its evidence
in **Cases**. Export a fresh assessment. Check the assignment and export in
**Journal**. Development storage should block rollout. The demo loses state
when stopped.

## Deploy the platform

Use the [gateway chart](../deploy/helm/contextosd/README.md) with Kubernetes
1.30 or later. Tower is opt-in. Use the same image for both services, built
from this checkout or a release containing the platform commands. The
alpha.31 release image predates these changes.

1. **Prepare the gateway.** Start with your existing gateway values and
   [production configuration](../deploy/contextosd.example.toml). Configure
   dispatch providers, packs, adapters, approval rules and tenant-bound
   workload credentials. Validate with `contextosd --check-config gateway.toml`
   using the target environment and mounted pack paths. Expose the gateway
   over HTTPS to Tower, for instance through a private TLS ingress. The
   in-cluster HTTP service URL alone will fail the production source check.
   Restrict direct agent egress to the governed path.
2. **Give each tenant its own source.** Issue a dedicated reader with only the
   `audit:read` scope and a separate control key for that same tenant.
   Store the hashes from `ctx hash-key` in gateway configuration. Keep the raw
   values in Tower's Secret. Do not reuse a reader across tenants. Example
   gateway entries for the first source follow. Replace the digest placeholders
   and repeat with distinct principals and keys for the second tenant.

   ```toml
   [[api_keys]]
   tenant_id = "support"
   principal_id = "tower-support-reader"
   key_sha256 = "sha256:<reader-digest>"
   scopes = ["audit:read"]

   [[api_keys]]
   tenant_id = "support"
   principal_id = "tower-support-control"
   key_sha256 = "sha256:<control-digest>"
   scopes = ["control"]
   ```

3. **Prepare Tower.** Copy [the two-team configuration](../deploy/towerd.platform.toml)
   to `towerd.toml`. Set the gateway URLs, source IDs and business units.
   Register the exact redirect URI, including the trailing slash, with your
   OpenID Connect provider. Ensure the ID token has the configured principal
   and groups claims. Map team owners, independent reviewers and operations
   staff. A person in groups with conflicting source scopes cannot sign in.
   Restrict the organisation-wide admin group. See [identity setup](tower/09-operations.md).
4. **Provision secrets and storage.** The chart reads an existing gateway
   Secret and a distinct Tower Secret named `towerd` by default. For the sample,
   the latter supplies `TOWER_DATABASE_URL`, `TOWER_JOURNAL_SEED` (32 random
   bytes as hex), `SUPPORT_READER`, `SUPPORT_CONTROL`, `FINANCE_READER` and
   `FINANCE_CONTROL`. Give all Tower replicas the same dedicated PostgreSQL
   database, signing key and configuration. Keep the gateway database and
   signing identity separate. Tower runs its own store migration on startup.
   Budget connections for every replica plus rolling upgrade surge.
   Mount private CA bundles or client identities through `tower.extraVolumes`
   and `tower.extraVolumeMounts`. Use `tower.extraEnv` for `CONTEXTOS_CA_BUNDLE`.
   Helm values and the ConfigMap must contain references only.
5. **Connect ingress and monitoring.** Tower defaults to a private ClusterIP
   on port 8090. Its NetworkPolicy admits this release's gateway pods. Add
   ingress and monitoring peers matching your cluster. The optional ingress
   routes only `/tower` and `/api`. Terminate TLS and enforce HTTPS at the
   controller. Keep metrics, probes and provider endpoints private. Use a
   policy-enforcing CNI. Configure `tower.egressTo` for PostgreSQL, gateways,
   the identity provider and configured integrations. Empty leaves outbound
   traffic unrestricted. This example extends a gateway values file.
   When using a private gateway ingress, also admit its controller under
   the gateway's `networkPolicy.ingressFrom`.

   ```yaml
   tower:
     enabled: true
     ingress:
       enabled: true
       host: tower.example.com
       tlsSecretName: tower-tls
     ingressFrom:
       - namespaceSelector:
           matchLabels: { kubernetes.io/metadata.name: ingress-system }
         podSelector:
           matchLabels: { app.kubernetes.io/component: controller }
       - namespaceSelector:
           matchLabels: { kubernetes.io/metadata.name: monitoring }
         podSelector:
           matchLabels: { app.kubernetes.io/name: prometheus }
   # Enable these only with the monitoring CRDs installed.
   serviceMonitor: { enabled: true }
   prometheusRule: { enabled: true }
   ```

6. **Validate and install.** Set `IMAGE_REPOSITORY` and `IMAGE_DIGEST` to the
   built image repository and digest, including the `sha256:` prefix. Use a
   namespace that already has the secrets. Supply the complete gateway and
   Tower values on every upgrade.

   ```sh
   towerd --check-platform towerd.toml
   helm upgrade --install platform deploy/helm/contextosd \
     --namespace contextos --values my-values.yaml \
     --set image.repository="$IMAGE_REPOSITORY" --set image.digest="$IMAGE_DIGEST" \
     --set tower.enabled=true --set-file tower.config=towerd.toml \
     --atomic --timeout 10m
   kubectl -n contextos rollout status deployment/platform-contextosd-tower
   ```

Check the identity provider from a host with the deployment's network path and
CA bundle. `--check-sso` fetches discovery and the signing keys once and exits.
It does not need the other secrets and cannot see who belongs to which group,
so follow it with a sign-in by one person from each group.

```sh
towerd --check-sso towerd.toml
```

The static preflight checks configuration without contacting services or
reading credentials. The chart runs the same check through
`towerd --platform-config` before startup. It requires production mode,
PostgreSQL, positive pool limits and timeouts, the chart listener and console,
independent lifecycle and restore approval, a sign-in method, a static source
and distinct credential references. Ordinary `towerd --config` remains available.
Changing Tower's TOML rolls its pods. Restart the deployment after rotating
environment-based secrets. Verify each control credential with a staging drill.
The example leaves journal archiving and risk notification webhooks for the
operator to configure. Both appear as advisories until configured. See the
[Tower operations reference](tower/09-operations.md) for both integrations.

## Decide whether to expand

`/healthz` checks the process and `/readyz` probes the store. Use **Rollout
readiness** or authenticated `GET /api/readiness` for the rollout decision.
The result is advisory. It cannot authorise a tool call. A strict automation
gate for a **whole organisation** can require all checks and expected sources
as follows. Run against your HTTPS endpoint using an unrestricted viewer token
from your secret manager.

```sh
curl -fsS -H "Authorization: Bearer $TOWER_VIEWER" \
  "$TOWER_URL/api/readiness" -o readiness.json &&
jq -e '.schema_version == 1 and .scope == "organisation" and .status == "ready"
  and (.sources | map(.id) | sort) == ["finance-prod", "support-prod"]' readiness.json
```

| Result | Interpretation |
|---|---|
| `blocked` | At least one required check failed. Resolve it and reassess. |
| `attention` | Required checks passed. Review SSO, risk alerts, journal archiving or control credential coverage. |
| `ready` | All checks in the stated scope passed at the time of collection. |

Required checks cover source coverage, current nonempty verified chains at
the reported head, distinct tenants, tenant-only audit readers, and production
gateways with PostgreSQL, dispatch and packs. They require observed agent
activity, ownership and current independent reviews, no open critical or high
findings and no untracked, unassigned or overdue work. An organisation review
also checks registry reconciliation, queued kill-switch delivery, durable
Tower storage and independent approvals. Limited reports exclude those global
checks and global configuration advisories. An agent spanning multiple sources
is included only when all its sources are visible. The unowned group also
includes findings that apply to the fleet.

The assessment combines one replica's observations with stored records.
Recheck during rollout after collectors converge. Validate externally that
all expected sources are present, identities and alert delivery work,
workloads cannot bypass the gateway, and the deployment meets recovery and
latency objectives. A passing result does not certify these properties.

**Export.** Use **Export JSON** or `POST /api/readiness/report` with an
empty object. Compare the SHA-256 of the downloaded file, byte for byte,
with `report_digest` in the `readiness_report_exported` entry of the
[independently verified journal](tower/09-operations.md#backup-and-audit).
Reformatting JSON changes its file digest. The journal also records the
requester, time, scope type and result.

## Remediation and monitoring

**Findings** offers queues for the current principal, urgent, overdue,
unassigned and untracked work. Select a team from the readiness table or
filter by owner, severity or rule. A risk reviewer or operator assigns a
principal and records a reason. Use the exact principal ID the assignee sees
in Tower. Assignment does not grant access or verify directory membership.
Only evidence clearing the issue or a valid waiver resolves a finding. A
linked case tracks the incident separately.

The configurable `[governance.finding_target_hours]` defaults are 24 hours
for critical, 72 for high, 336 for medium and 720 for low. Targets must be
nondecreasing and within 1–8760 hours. They use elapsed UTC time from the first
recorded detection. Escalation, reassignment and reopening a retained finding
preserve that time. A new finding may wait up to the next successful minute
sweep for a deadline. Assigning it starts tracking immediately. A replica
with incomplete evidence defers automatic clearance. Investigate stale or
paused collectors before relying on resolved counts.

Enable the [alert rules](../deploy/alerts/tower-rules.yaml) through the chart
or load them separately. Keep `/metrics` private. The gauges contain aggregate
counts without team or principal labels. Use the maximum across replicas for
shared counts. Also monitor scraper availability.

| Alert | Response |
|---|---|
| `TowerEvidenceIncomplete` | Check source health, collector errors and store access. Reverify any broken chain. |
| `TowerFindingJournalPending` | Check store health and Tower's logs. The changes are saved. Recovery writes their journal entries once the store accepts them. |
| `TowerRemediationOverdue` | Review the Overdue queue, confirm ownership and link an incident when needed. |
| `TowerKillSwitchUndelivered` | Inspect pending delivery and confirm each affected runtime's actual state. |

Each finding is its own record, so there is no fixed limit on how many are
tracked and assignments to different findings do not contend. A resolved
finding's details are removed after 30 days. Lists, readiness and metrics still
read every finding, so their cost grows with the fleet. Measure it with the
drill below before a large expansion.

## Recovery and rollback

Back up both databases and retain the matching signing keys, release values,
packs and trust configuration. Before upgrading, restore backups into an
isolated staging network with outbound actions disabled. Compare journal and
audit heads against independently retained evidence. Exercise a rolling
restart, an assignment from a second replica and recovery of a pending action.
Never resend an uncertain provider action to test recovery.

### Upgrade from a shared findings document

Tower up to alpha.31 kept all findings in one document. The first start of a
newer version moves them into separate records, keeps owners and detection
times, and journals `agent_findings_migrated`. **Stop every older replica
first.** One left running would write to the old document again, and the next
start would refuse to choose between two versions of a finding.

1. Back up the Tower database.
2. Scale the old deployment to zero and wait for its pods to exit.
3. Deploy the new version. Replicas may start together.
4. Confirm one `agent_findings_migrated` journal entry whose `count` matches
   the findings tracked before.

If startup reports `different finding versions during migration`, an older
replica wrote after the move. Both versions stay in the store. Stop
it, restore the backup and start again from step 3. Changes made since the
backup must be entered again.

### Rehearse load and recovery

Two drills run against disposable local containers. They need Docker, and
the load drill also needs a Rust toolchain. Neither accepts an address, so
they cannot touch an existing deployment.

```sh
cargo build -p towerd && python3 examples/platform/sso.py
python3 examples/platform/drill.py --release --report drill.json
```

The first signs five people in through a real Keycloak using the group mappings
in [the two-team configuration](../deploy/towerd.platform.toml). Three get
their role and sources. One in conflicting groups and one in none are refused,
and a used authorization code is refused.

The second seeds a gateway and Tower with 2,500 findings, sends concurrent
reads and assignments to two Tower replicas and fails on any error or a 95th
percentile above `--p95-ms`. It then backs up both databases, destroys the
server and restores into an empty one. A new process must verify both signed
chains to the same heads, find the same findings, case and queued revocation,
and continue writing. The report has latency percentiles, throughput and the
backup and restore times.

| The drills show | Your site must still show |
|---|---|
| Sign-in and scope rules work with an OpenID Connect provider | Your provider's claims, group membership changes and offboarding |
| Restored backups verify and accept new writes | Backup schedule, retention, off-site copies and data lost since the last backup |
| Latency and recovery time on the machine that ran them | Both, on your database, network and fleet size, against your objectives |

For an application rollback, select the previous tested release in
`helm history` and roll back only after checking database and configuration
compatibility. Prior binaries cannot read new governance settings. They
also look for findings in the old shared document, which is empty after the
upgrade, so they would show no owners and restart every deadline. Restore the
pre-upgrade backup before running one, or use a compatible forward fix. Recheck evidence continuity
and pending approvals, revocations and findings before resuming expansion.
