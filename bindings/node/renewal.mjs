// No keys or implicit background worker. The caller supervises the promise.
import { ContextOSHTTPError } from "./errors.mjs";

function wait(signal, ms) {
  if (signal.aborted) return;
  return new Promise((resolve) => {
    const timer = setTimeout(finish, ms);
    function finish() {
      clearTimeout(timer);
      signal.removeEventListener("abort", finish);
      resolve();
    }
    signal.addEventListener("abort", finish, { once: true });
  });
}

function transient(error) {
  if (error instanceof ContextOSHTTPError) {
    return [429, 503].includes(error.status) ||
      ["workload_renewal_conflict", "workload_binding_changed"].includes(error.code);
  }
  return error?.name === "TimeoutError" ||
    ["ECONNRESET", "ETIMEDOUT", "UND_ERR_SOCKET"].includes(error?.cause?.code);
}

export async function maintain(run, verify, { signal, onEvent }) {
  const generation = run.executorGeneration;
  let failures = 0;
  function check() {
    if (generation !== run.executorGeneration) throw new Error("executor generation changed during workload renewal");
  }
  function emit(event, status) {
    onEvent?.({ event, run_id: run.runId,
      ...(status && { revision: status.current.revision, expires_at: status.expires_at }),
      ...(status?.quarantine && { escalation_id: status.quarantine.escalation_id }) });
  }
  while (!signal.aborted) {
    check();
    try {
      const plan = await run.workloadSchedule();
      if (signal.aborted) return;
      if (plan.action === "stop") {
        emit(plan.reason);
        return;
      }
      check();
      const status = plan.workload;
      if (status.run_id !== run.runId || status.current.executor_generation !== generation) {
        throw new Error("renewal schedule does not belong to this executor");
      }
      if (plan.action === "wait" && Number.isInteger(plan.retry_after_ms) &&
          plan.retry_after_ms > 0 && plan.retry_after_ms <= 30000) {
        failures = 0;
        await wait(signal, plan.retry_after_ms);
        continue;
      }
      if (plan.action !== "renew") throw new Error("invalid workload schedule");
      emit(plan.reason, status);
      if (signal.aborted) return;
      const previous = { ...status.current };
      const renewal = await verify(status, signal);
      if (signal.aborted) return;
      check();
      if (["statement_sha256", "revision", "executor_generation"].some((k) => previous[k] !== renewal.previous?.[k])) {
        throw new Error("verifier returned a different predecessor");
      }
      const receipt = await run.renewWorkload(renewal);
      failures = 0;
      emit("renewed", receipt);
      await wait(signal, 100);
    } catch (error) {
      if (signal.aborted && error?.name === "AbortError") return;
      if (!transient(error) || failures >= 3) throw error;
      emit("retry");
      await wait(signal, (250 + Math.random() * 250) * 2 ** failures++);
    }
  }
}
