# Employee onboarding

HR asks an agent to add employee `emp_42` to the design team and order a
laptop. Can the same agent grant payroll access? Can it change the laptop
model after Finance approves the order? What happens if the ticket arrives
twice?

Run from the repository root or an unpacked archive containing this example.
You need Bash and Python 3.9+. A source checkout also needs the pinned Rust
toolchain.

```sh
./examples/onboarding/run.sh
```

[The script](demo.py) starts `contextosd` with an in-memory store and sends
six calls through the Python client. The local MCP server records the tool
names and arguments it receives. The script checks that the directory gets
one request for `design` and Procurement gets one request for a `standard`
laptop. Any unexpected decision fails the demo.

## Follow the decisions

1. **Who may start the workflow?** The [Context Pack](pack.json) allows an
   HR coordinator to request onboarding. It makes two tools available to the
   agent, one for the directory and one for Procurement.
2. **Which access did HR authorize?** In [the run request](run.json),
   `task_authorization` names the employee and the `design` group. The
   [directory manifest](add_member.json) maps the actual `employee_id` and
   `group_id` arguments to that scope. Requesting `payroll-admins` through
   the same tool fails with `outside_task_authorization`.
3. **Which order did Finance approve?** [The gateway configuration](contextosd.toml)
   classifies laptop orders as high risk. The development reviewer approves
   the standard model. Switching to premium creates a separate approval
   request. Only the original order can use the existing approval.
4. **Has this already happened?** A second run submits the same membership
   change with a new operation key. The directory tool's `intent` uses the
   employee and group together to recognize repeats for 24 hours. The gateway
   returns `effect_repeated_across_runs`. The [laptop tool](order_laptop.json)
   uses the employee ID alone for its own 24-hour window.

## Inspect the evidence

After the gateway stops, the script runs `ctx audit-verify` on
`receipts/onboarding/entries.json` and `keys.json`. Set `CONTEXTOS_RECEIPT_DIR`
to save the files elsewhere. With `jq`, inspect the decisions in sequence.

```sh
jq -r '.entries[] | [.sequence, .kind, .payload.verdict, .payload.outcome] | @tsv' \
  receipts/onboarding/entries.json
```

Look for two `confirmed` outcomes, one `approval_redeemed`, and a
`repeated_effect_refusal`. The second run passes authorization, but the
gateway records `not_dispatched` when it detects the duplicate.

The demo uses synthetic identities, a scripted reviewer, and a development
signing key. Its state disappears on exit. For a deployment, connect
[trusted services](../../docs/GUIDE.md#4-integrate-your-services), use a
[durable store](../../docs/GUIDE.md#12-operate), and
[verify the audit against independently trusted keys](../../docs/GUIDE.md#11-verify-the-audit-trail-independently).
