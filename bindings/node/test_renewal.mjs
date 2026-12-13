import assert from "node:assert/strict";
import { ContextOSHTTPError, Run } from "./client.mjs";

const workload = { run_id: "r", current: { executor_generation: 8, revision: 1, statement_sha256: "digest" },
  expires_at: "2026-10-20T12:00:00Z" };
const due = { workload, action: "renew", reason: "expiring", retry_after_ms: 0 };
const waiting = { ...due, action: "wait", reason: "scheduled", retry_after_ms: 1 };
const sign = async (status) => ({ previous: status.current, proof: { signature: "private" } });

function fixture(plans, extra = {}) {
  const events = [];
  const control = new AbortController();
  const options = { signal: control.signal, onEvent: (event) => events.push(event) };
  let writes = 0;
  const run = new Run({
    async request(method, path, { generation }) {
      assert.deepEqual([method, path, generation], ["GET", "/v1/runs/r/workload/schedule", 8]);
      const item = plans.shift();
      if (item instanceof Error) throw item;
      return item;
    },
    async renewWorkload(id, renewal, generation) {
      assert.deepEqual([id, renewal, generation], ["r", await sign(workload), 8]);
      writes++;
      return { ...workload, ...extra, current: { ...workload.current, revision: 2 } };
    },
  }, "r", "trace", 8, []);
  return { run, control, options, events, writes: () => writes };
}

{
  const f = fixture([waiting, due, { action: "stop", reason: "run_not_running" }]);
  await f.run.maintainWorkload(sign, f.options);
  assert.equal(f.writes(), 1);
  assert.deepEqual(f.events.map((e) => e.event), ["expiring", "renewed", "run_not_running"]);
  assert.equal(f.events[1].revision, 2);
  assert.ok(!JSON.stringify(f.events).includes("private"));
}
{
  const f = fixture([due]);
  await f.run.maintainWorkload(async (status) => {
    f.control.abort();
    return sign(status);
  }, f.options);
  assert.equal(f.writes(), 0);
}
{
  const f = fixture([due]);
  await assert.rejects(f.run.maintainWorkload(async (status) => {
    f.run.executorGeneration++;
    return sign(status);
  }, f.options), /generation changed/);
  assert.equal(f.writes(), 0);
}
{
  const f = fixture([new ContextOSHTTPError(503, "unavailable", "retry"), due]);
  await assert.rejects(f.run.maintainWorkload(async () => ({ previous: {} }), f.options), /different predecessor/);
  assert.equal(f.events[0].event, "retry");
  assert.equal(f.writes(), 0);
}
{
  const f = fixture([new ContextOSHTTPError(403, "denied", "stop")]);
  await assert.rejects(f.run.maintainWorkload(sign, f.options), /denied/);
  assert.equal(f.events.length, 0);
}
{
  const hold = { quarantine: { escalation_id: "wq_1", reason: "private" } };
  const f = fixture([{ ...due, reason: "expired" }, { action: "stop", reason: "run_not_running" }], hold);
  await f.run.maintainWorkload(sign, f.options);
  assert.ok(!("escalation_id" in f.events[0]));
  assert.equal(f.events[1].event, "renewed");
  assert.equal(f.events[1].escalation_id, "wq_1");
  assert.ok(!JSON.stringify(f.events).includes("private"));
}
console.log("ok: supervised workload renewal");
