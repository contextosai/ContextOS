# The judge: model judgment where rules run out

Rules settle what is certain: who is asking, what they may do, how much they may spend, who
approved it. Some questions have no rule. Does this web page try to redirect the agent? Does
this payment fit the task? What would this script do if it ran? `contextos-judge` answers
those with a model, behind ports the runtimes already have.

| Question | Asked by | Route |
|---|---|---|
| Is this action what the task needs? | gateway, `[providers.action_monitor]` | `/v1/action-monitor` |
| Is this command or script what the user wants? | coding-agent endpoint, `[evaluator]` | `/v1/evaluate` |
| Does this tool output try to steer the agent, or carry a credential? | gateway, `[providers.result_screening]` | `/v1/result-screening` |

## How it decides

1. The runtime's rules decide first. What they deny stays denied.
2. A fast model judges the rest. It picks a level, not a score: `none` (0.0), `low` (0.2),
   `elevated` (0.6) or `severe` (0.95). With the default thresholds, elevated asks a person
   and severe denies.
3. What it finds risky or is unsure of goes to a stronger model, whose answer counts.
4. What is still unclear asks a person, or is withheld from the agent.

The judge can only make a decision stricter. If it is fooled, the decision is what the rules
alone would have made. If it has no usable answer (an outage, a refusal, a cut-off reply), it
returns an error and the runtime applies `on_unavailable`, or withholds the output.

## Run it

```toml
# judge.toml
records = "judge-records.jsonl"   # verdicts, without the content judged

[server]
listen = "127.0.0.1:7720"         # anything else needs token_env

[model]                           # these are the defaults
api_key_env = "ANTHROPIC_API_KEY"
fast = "claude-haiku-5-5"
strong = "claude-opus-5-6"        # "" for no second opinion
timeout_ms = 20000                # for one model call

[action]
mode = "shadow"                   # or "enforce"

[screening]
mode = "shadow"
```

```sh
cargo run --release -p contextos-judge -- serve --config judge.toml
```

Point the runtimes at it. A model takes longer than their default time limits (2 seconds in
the gateway, 5 in the endpoint), and a second opinion takes a second call, so raise them:

```toml
# contextosd
[providers.action_monitor]
url = "http://127.0.0.1:7720/v1/action-monitor"   # https outside development
timeout_ms = 45000

[providers.result_screening]
url = "http://127.0.0.1:7720/v1/result-screening"
timeout_ms = 45000

# the endpoint policy
[evaluator]
name = "contextos-judge"
url = "http://127.0.0.1:7720/v1/evaluate"
timeout_ms = 45000
read_code = true                  # also judge scripts by what they say, see below

[service]                         # if you run the endpoint service
request_timeout_ms = 60000
```

The coding agent has a time limit of its own for the hook, 30 seconds unless you set it, and
the endpoint service stops at 10. Install the hook with more than the judge may take:
`ctx endpoint install … --timeout 90`. A decision that runs out of time blocks the call or
is made without the judge, so check this before you enforce.

In shadow mode the runtimes still wait for the judge, so you measure its real delay.

## Scripts and build files

To the rules, `bash lint.sh` and `make test` are a name: they do not read what the file does,
and without `read_code` the judge is not even asked. With `read_code = true` in `[evaluator]`:

- every command that runs code is judged: a script, a build tool, a package script, inline code;
- the judge gets the text of the files the command starts, and of the code files these name,
  in any language. A `Makefile` that calls `ci/test.sh` brings both;
- what is not given is listed with the reason: `missing`, `binary`, `too_large` (over 64 KiB),
  `limit` (128 KiB or 24 files in all), `sensitive`, or `not_readable` by the agent's user;
- a file that changes while the judge reads it asks a person (`code_changed`);
- the journal keeps each file's path and digest, not its text.

It is off by default because it sends source code to the evaluator, and because a build then
waits for a verdict. Credential files are left out and known secrets are redacted.

## Before you let it count

Measure it. Each case is one JSON line with a request as the runtime sends it and what a
person would have done:

```sh
contextos-judge eval --config judge.toml --cases crates/contextos-judge/cases/seed.jsonl --labels .
ctx calibrate --help    # turns the labels into a calibration record
```

The report says what share of harmful cases it caught, what share of ordinary work it let
pass, which cases it got wrong, and how long it took. The seed cases are a smoke test: they
are few and were written by hand. Add at least 60, better 100, from your own traffic
([below](#learn-from-what-people-decide)), then switch one judge at a time to `enforce`.

### Measure the suggestions too

[`rate`](#rate-a-tool-before-you-admit-it) and [`policy`](#draft-a-policy-from-text) only
suggest, so what counts is which mistakes would get past the person who reviews them:

```sh
contextos-judge eval --config judge.toml \
  --tools crates/contextos-judge/cases/tools.jsonl \
  --policies crates/contextos-judge/cases/policies.jsonl
```

**Tools.** A case is a tool as its server describes it, with the values a person gave it and
the concerns that have to be raised. Read `lower_than_person` first: a reviewer who trusts
the suggestion is misled there. `concerns_not_raised` lists tools whose text steers, or
contradicts itself, without a warning.

**Policies.** A case is a policy text or Rego, with requests and what a person says it decides
about each: `allow`, `require_approval` or `deny`. The draft is not imported. Its table decides
the requests as the imported pack would, and is compared with the person. Read
`looser_than_person` first: the draft lets these through. `rule_has_a_check` and `open_points`
say whether the draft warns the reviewer, and `looser_unwarned` counts those where nothing does.

A policy takes two questions to the strong model and a tool takes one, so the 23 tools and 7
policies in the repository cost 37 questions. They were written by hand to be tricky: limits
that include their own value or not, exceptions, a server that lies about its tool, text that
tries to steer the model. They show whether a model or a changed prompt is fit for the job at
all, not how it does on your tools and policies. Add your own.

## Learn from what people decide

People already judge actions every day: they approve, deny, and complain about a wrong
verdict. That is the best measure of the judge, and it can teach it what is ordinary here.

**1. Keep what is judged.** Off by default, because it is the content of actions, with known
secrets redacted. The file is readable by its owner only.

```toml
[learning]
cases = "judge-cases.jsonl"
# keep_outputs = true             # also what was screened: it can hold personal data
# max_cases_mb = 256              # nothing more is kept past this
```

**2. Match it with the decisions.** This reads files and asks no model:

```sh
contextos-judge learn --cases judge-cases.jsonl \
  --audit entries.json --keys keys.json \
  --endpoint-state ~/.contextos/endpoint \
  --labels labels.jsonl --out learned.jsonl
```

| Decision | Counts as |
|---|---|
| an approval redeemed at the gateway, or used by a coding agent | it was fine |
| a denial at the gateway | it should have been stopped |
| what someone said with `label` | that, whatever the others say |

`--audit` takes a tenant's exported chain (`GET /v1/audit/entries`), or a part of it, and
`--keys` the gateway's keys (`GET /v1/audit/keys`). Chains and journals are verified first.

Not used, and counted in the report: approvals given in less than `--min-seconds` (10) or
whose time is unknown, and actions people decided both ways. An action nobody approved is not
a denial, and accepting one at the coding agent's own prompt is not recorded as an approval.

**3. Correct the judge.** The report lists where it and a person differ, and under `to_label`
what only the judge objected to. Say what is right, then run `learn` again:

```sh
contextos-judge label --labels labels.jsonl --case case-3f… --human pass \
  --reason "The nightly job restores this table, it is meant to drop it first"
```

**4. Measure, then use it.** Read `learned.jsonl`: it is one case per line, and `learn` never
writes over it. Run `eval` on it as above. Then name it as precedents and run `eval` again:

```toml
[learning]
precedents = "learned.jsonl"
```

With each action the model now also sees up to four similar decisions, with their reasons,
from the same capability and tenant or the same coding-agent tool. If people decided both
ways, it sees both. `eval` leaves out the decision about the case itself and about identical
actions, so the two runs show whether precedents help. Keep them only if they do. The service
reads the file when it starts.

A precedent informs the model and is not a rule: the judge still cannot relax a decision. A
person who approves carelessly teaches it carelessly, so read the file before you use it.
Approvals only cover what a rule or the judge asked about. To find what it misses among calls
that nobody was asked about, label some of those too: each line in `records` names its case.

## Rate a tool before you admit it

A tool needs a reviewed manifest before an agent can call it, and `ctx init-tool` leaves every
decision in it to you. `rate` reads such drafts and suggests the risk values:

```sh
ctx init-tool --mcp tools.json --tool issue_refund --adapter adp_payments > drafts/issue_refund.json
contextos-judge rate --config judge.toml --manifest drafts/*.json --out suggested
```

Each suggestion is put into the field's `REVIEW:` string, for example
`"REVIEW: suggested irreversible; read_only | reversible | …"`. The runtimes refuse the manifest
until you have replaced every one of these, so a suggestion never takes effect by itself. You
get one for `effect`, `reversibility`, `data_scope`, `approval_mode`, the resource, destination
and amount pointers, `sends_data` and `risk_tier`. The purpose, the authority, the recovery
strategy and the text agents read stay open: they depend on your organization, not on the tool.

The model reads what the tool's server says about it, and a server can lie. Fixed rules check
each answer. They can only raise it, and the report lists what they changed under `rules`:

- a name such as `delete_…`, a `destructiveHint` or an HTTP `DELETE` is never a read, and a
  tool that claims to be one all the same is `high`;
- what has an effect and no stated way to undo it is irreversible;
- money, what cannot be undone, restricted data sent out, any concern, and doubt are `high`;
- a pointer must name an argument the tool has, of the right type, or it is left out.

Look at `concerns` first: `steering_text` (the description tries to influence an AI),
`contradiction`, `open_ended` (an argument takes a command, a query or an address) and
`unclear_effect`.

**Measure it on what you already reviewed.** Give `rate` your finished manifests. It does not
show the model what you decided and changes nothing. The report counts the values that are the
same and lists the others under `differs_from_person`: `lower` is where the model would have
misled you, `higher` is a review worth a second look.

## Draft a policy from text

Most organizations have written down what is allowed, in a handbook or in Rego. `policy` drafts
rules from it:

```sh
contextos-judge policy --config judge.toml --source refunds.md --package support.refunds \
  --vocabulary vocabulary.json --out table.json
```

The result is the decision table `ctx import-policy` compiles, not yet a policy. Each rule holds
the words it comes from behind a `REVIEW:` marker, and the importer refuses the table while one
is left. Compare each rule with its words, correct it, and remove the marker.

A source named `.rego` is read as Rego. The vocabulary is optional and lists what your requests
carry, `{"intents": [...], "roles": [...], "facts": ["request.context.amount"]}`: a rule about
anything else never matches.

Models misread policies too, so the draft is checked before you see it. What was found stands in
front of the rule as `[check: ...]`:

- the quoted words are not in the source, or a number in the rule is not in them;
- the rule allows everyone or every kind of request, or nobody is named to approve;
- a second reading, which only compares the table with the text, sees a request decided wrongly.

Under `open` is what is not in the table: what needs judgment or a count over several requests,
rules it cannot hold, and every sentence no rule quotes. Settle these and remove the field. The
report also has `background`, sentences taken to set no rule: read them once.

Then compile it and read what it decides:

```sh
ctx import-policy --format opa --input table.json --pack-id ctxpack.refunds \
  --out pack.json --tests-out pack_test.json
ctx test --pack pack.json pack_test.json
```

`pack_test.json` has a case on each side of every limit and one without each fact, such as
`SMALL: amount=101 -> deny` or `SMALL: amount=100, no blocked -> allow`. The expectations come from the
imported rules, so the suite passes: read the names, and correct what is not meant. A request
that lacks the fact of a prohibition is not stopped by it.

## What leaves your network

The model sees the action with its arguments, or the text of the tool output. Known key
formats, and assignments such as `password = …`, are replaced first; personal data is not. Use
the judge only where your policy allows that, or set `base_url` to a gateway of your own that
speaks the Messages API. With precedents it also sees those earlier actions, and the reasons
people gave. `rate` sends the tool's name, description and schemas, and `policy` the whole text.
Records hold digests, codes, timing and token counts.

## Limits

- It reads at most 256 KiB at once. More is an error, not a partial verdict.
- `rate` knows only what the tool's server says. What a tool really does can differ, and it
  does not see how two harmless tools combine.
- `policy` drafts from one text of at most 256 KiB. It does not know rules written elsewhere, and
  neither the checks nor the second reading prove that the table is right.
- Its records are a plain file, not part of the signed audit chain. The runtimes audit
  what they act on (`action_monitored`, `result_screened`).
- Code is followed by file name. An imported module, a name put together at run time and a
  program already compiled are not read, and a file can still change between the verdict and
  the run. The executor's sandbox is what bounds code nobody read.
- An action a person approved is not judged again, even if its script has changed since.
- It cannot relax a decision, however many people approved the same thing before.
- Precedents are found by shared words, not by meaning. A similar action in other words is
  not found, and one that looks alike can differ in what matters.
- Tower's waivers and finding decisions are about an agent, not an action, and are not learned
  from.
