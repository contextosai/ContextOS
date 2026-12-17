# Roll out a coding-agent policy

Use **Coding agents → Rollouts** to put a signed policy on a small group of
developer machines, see which machines are healthy, and change the fleet
default only after review. An operator can withdraw the pilot or restore the
previous release. Devices receive assignments when they report to Tower.

## Try it without enrolling a machine

From the source tree, run the drill with the pinned Rust toolchain.

```sh
cargo run --locked -p towerd --example rollout_drill
```

The drill starts a real, in-memory Tower on loopback. Three simulated laptops
enroll and sign reports. A failed check on the second laptop blocks promotion.
After recovery the third laptop receives the release. The drill then restores
the original signed policy on all three and exits.

To take over after the second laptop recovers, build the console and run the
interactive drill.

```sh
npm ci --prefix tower
npm run build --prefix tower
cargo run --locked -p towerd --example rollout_drill -- --serve
```

Open the printed URL. Use `demo-platform` to promote, enter the change
reference `CHG-702`, and watch **Find pending devices** until all three have
reported. Use **Roll back fleet** to restore the baseline. To try review from
scratch, plan another change and use `demo-reviewer` in another tab. Test
devices report every ten seconds. The drill sets the observation interval to
zero and uses public development keys. Stop it with Ctrl-C.

### Test restart and replica coordination

Set `CONTEXTOS_ROLLOUT_TEST_DATABASE_URL` to a **fresh disposable PostgreSQL
database** for each run. This test migrates the database and writes test
devices, releases and journal entries. It exits early if the variable is absent.

```sh
cargo test --locked -p towerd --test endpoint_rollouts postgres_reopens
```

The test seeds 10,000 synthetic inventory rows and enrolls two additional
devices with signing keys. It stops the first Tower during a pilot, reopens
the same store from two independent Tower instances and races their promotion
requests. Exactly one must succeed. A rollback on one instance must restore
the previous assignment on the other.

The in-memory inventory test runs without a database. It checks paging,
filtering, a 200-device pilot, 500 pins, 500 revocations and withdrawal.
Both tests seed rows directly. Measure report throughput separately using
your expected arrival patterns and database configuration.

```sh
cargo test --locked -p towerd --test endpoint_rollouts ten_thousand
```

## Prepare the deployment

1. Upgrade all Tower replicas together. Use PostgreSQL for persistent shared
   records, the same journal signer and policy keys, and identical rollout
   settings. Give each person a unique principal ID, including across identity
   provider and API key sign-in. Assign the `operator` and `risk` roles to
   different people.
2. Review device-specific assignments and outstanding enrollment tokens.
   A pinned device keeps its own policy, including during a fleet suspension.
   Return devices that should follow the fleet before making review mandatory.
   Replace release-specific enrollment tokens with fleet tokens.
3. Configure the existing `[endpoints]` section on every replica. Retain the
   trusted public `policy_keys`. Keep private signing keys outside Tower.

```toml
[endpoints]
# Retain your configured policy_keys here.
require_rollout = true
rollout_observation_seconds = 1800
rollout_require_protected = false
stale_after_minutes = 60
```

`require_rollout` defaults to `false` for compatibility. When enabled,
direct upload-and-publish, manual publishing, assignment to individual
devices, manual return to fleet, and issuing tokens with a release return
`409 rollout_required`. Redeeming an older token with a release returns
`403` without consuming a use. Drafts, signed uploads and ordinary fleet
enrollment still work. With review optional, an open rollout temporarily
blocks direct assignments and the issue and redemption of release-specific
tokens until the request closes. Never run older replicas that
can write assignments alongside this workflow.

4. Schedule `ctx endpoint report` on each device. Allow time for delivery
   and the next report that confirms installation. Keep clocks synchronized.
   Check that both releases will stay trusted and valid through the change
   window, including time to recover. Review endpoint version compatibility
   and distribute new trust keys before signing with them.

## Run a change

Use the **Inbox** to hand the change between teams. Independent risk
reviewers see requests awaiting their decision. Operators see when to
start, investigate a failure, monitor the pilot or promote. After a change
to the fleet default, operators see delivery progress until all eligible
devices last reported the current digest. An open request takes priority
over delivery follow-up. Select the change reference in the Inbox or
Journal to see the full record. The Inbox checks again every 15 seconds.

| Step | Who | What to do |
|---|---|---|
| Prepare | Policy signer and operator | Sign outside Tower with `ctx endpoint policy sign`. Choose **Endpoint policies → Upload signed bundle** and select the signed JSON. Upload alone assigns nothing. |
| Preview | Operator | Select **Plan rollout**. Search by hostname, device ID, OS or enrollment ID. Choose 1–200 distinct fleet devices across representative platforms and workflows. **Select page** adds the visible devices while preserving selections from other pages and searches. Leave at least one device outside the pilot when several are eligible. |
| Request | Operator | Compare the signed fields, review live fleet counts and the pilot IDs, then give the change reference and reason. Avoid personal data or credentials in notes. |
| Decide | Risk reviewer | Check the release, pilot, observation rule, rollback window and change reference. Approve or reject with a reason. The requester and uploader cannot review, even as admins. Approval changes no device. |
| Start | Operator | Select **Start pilot** in the change window. Only the selected devices get temporary assignments. An approved plan can still be cancelled before launch. |
| Observe | Operator | Check **Pilot health**. Open a device to investigate a failed check. Wait for clean reports or withdraw. An offline or revoked member cannot be silently removed. |
| Promote | Operator | After every pilot device qualifies, confirm the ticket to change the fleet default and remove the temporary assignments together. The fleet includes future enrollments. No timer promotes a release. |
| Verify | Operator | Compare the current default with last reported application counts. Find pending devices and check their last contact. A recorded publication is only an assignment. |
| Preserve | Auditor | Download the JSON record. Keep the plan digest, change reference and corresponding signed [Tower journal](06-api.md) entries. Verify the journal with `ctx audit-verify` against separately pinned keys. The JSON download itself is an unsigned view. |

**First policy and suspension.** With no fleet default, the first deployment
has no prior policy to restore. A bundle signed with `--suspend` is also
fleet-wide. Both use an empty pilot, require independent approval and publish
on **Start**. Use a new reviewed request to replace either. To suspend during
a change, first cancel the open request or withdraw its pilot. Reach offline
and separately pinned machines through your device management process.

### What counts as healthy

Every pilot device must submit a fresh signed report for this pilot with the
expected bundle and policy digests, mode, deployment profile, expiry and
active state. A pause, failed check, degraded guarantee, unresolved hold,
hook drift or repair, degraded integration, missing active hook, or observation
when enforcement is expected blocks it. At least one known integration must
be hooked. The ordinary setting permits partially protected integrations
and unverified guarantees. It accepts observation-only hooks for shadow mode.

Enable `rollout_require_protected` to require every reported integration to be
protected or verified for confined execution, with no unverified guarantees.
This excludes partial integrations such as Codex and Cursor, unsupported or
uninstalled integrations and observation-only hooks. Check eligibility before
enabling it. A device key authenticates a report. It cannot independently
prove that the machine measured its state honestly.

Healthy reports must span `rollout_observation_seconds` (default 1,800,
maximum 604,800). With zero, one qualifying report suffices. Tower uses
receipt times. A gap above the smaller of one hour and `stale_after_minutes`,
a failure, or a clock reversal resets the interval. With reports every 15
minutes and a 30-minute window, three healthy reports at 10:00, 10:15 and
10:30 qualify. Waiting until 10:30 without that last report does nothing.

## Recover

- **Before launch** an operator cancels, or a reviewer rejects a pending
  request. A changed plan needs a new review.
- **During the pilot** withdrawal removes only the pilot assignments. Check
  the current baseline first. If it has expired, endpoints follow its offline
  rules. A revoked device cannot receive further assignments.
- **After promotion** restore the previous release while it is still valid
  and trusted, the rollout still owns the fleet default and no other request
  is open. A superseded release cannot overwrite a later decision. If rollback
  is unavailable, submit a newly signed corrective release for review.
- **After an ambiguous HTTP failure** read the current rollout and journal
  before retrying. A committed change can be waiting for its journal entry.
  Concurrent or out-of-date transitions return `409`.

## Storage and capacity

The console retains up to 50 change records, protecting the current fleet
rollout from eviction. Export journal history according to your retention
requirements. Tower serializes one open change per fleet. Device lookup
returns 50 rows per page and reads the existing registry. Plan capacity for
registry writes from active pilot reports and verify latency against your
fleet size before deployment.

Expand **Registry usage** to see the canonical bytes and JSON values used
by inventory, enrollments, policies and rollouts together. The endpoint
registry has a 16 MiB and 500,000-value limit. The display excludes the
wrapper and pending journal entry, which also need space during writes.
Tower warns at 80% of either limit. Keep headroom for reports, revocations
and recovery. Pause expansion and review growth before reaching the limit.
A write over either limit fails. The number of devices that fit varies with
the size and history of their records.

Take a database backup before upgrading. Existing registry documents keep
their format. Older Tower versions cannot write a registry that has grown
past 1 MiB or 10,000 values. After crossing either threshold, use a compatible
Tower version for recovery. Rolling back a policy does not downgrade Tower.
