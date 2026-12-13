# Check governance coverage against provider activity

Use `ctx coverage` to reconcile an independent feed of tool and model calls
with a signed audit export. This catches calls that reached a provider without
a corresponding ContextOS claim, including calls with no correlation metadata.

## Prepare the two inputs

Export the full tenant chain from `GET /v1/audit/entries`, starting at sequence
1. Concatenate the pages into an array. Use independently trusted signing
keys and the last record hash from a trusted checkpoint, for example an
audit sink operated by a separate team. The CLI refuses masked entries, an
invalid signature, a different tenant or a truncated chain.

Collect one observation per provider request from a tool server, independent
egress proxy or model gateway. Include direct calls, failures and retries.
Assign each an independent unique `event_id`. Preserve the authoritative
tenant and target even if the other fields are unknown. Omit missing fields.
Never manufacture the observations from ContextOS's own audit export.

```json
[
  {"event_id":"provider-1","tenant_id":"acme","kind":"tool","target":"payments.refund",
   "agent_id":"agent1","run_id":"run1","operation_id":"op1","attempt_id":"attempt1",
   "action_digest":"sha256:REPLACE_WITH_BINDING_DIGEST"},
  {"event_id":"provider-2","tenant_id":"acme","kind":"model","target":"model-v2",
   "agent_id":"agent1","run_id":"run1","reservation_id":"usage1"},
  {"event_id":"provider-3","tenant_id":"acme","kind":"tool","target":"payments.refund"}
]
```

For MCP, record the JSON-RPC id as `attempt_id`, the approved capability id
as `target`, and `io.contextos/operationId` and `io.contextos/actionDigest`
from `params._meta`. Supply the run and agent from trusted correlation
data. For model traffic, record the model and reservation in the metering
gateway. Keep prompts, tool arguments and raw customer data out of the feed.

```sh
ctx coverage --tenant-id acme --head "$TRUSTED_HEAD" \
  --entries audit.json --keys trusted.json --observations provider.json \
  --report summary.md --fail-on-gap > findings.json
```

## Read the results

The Markdown summary counts matches and release refusals on existing runs.
The JSON output has the audit interval, reason counts and a row for each gap.
Exit 1 with `--fail-on-gap` includes an empty feed. Missing identity,
unrecognized runs, missing claims, substituted bindings and a second use
of the same claim all need investigation. An unconfirmed tool claim lacks
a later definitive, verified observation. An unconfirmed model call lacks a
verified settlement for the same model and reporter. Reconcile before retrying.

A match establishes correlation. It cannot prove an event was physically
routed through the gateway or that the provider feed was complete. Protect
the collector, compare its counts with provider totals and enforce
[network isolation](integrations/egress.md). To automate a check, run this
command when a complete export and its provider feed arrive. Keep distinct
output paths for each interval. The Markdown writer refuses to overwrite.
