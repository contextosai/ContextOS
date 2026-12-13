"""Supervised renewal. Every attempt starts with a fresh, generation-fenced read."""
import asyncio
import random
from urllib.error import URLError

from .errors import ContextOSHTTPError


_NETWORK_ERRORS = (TimeoutError, asyncio.TimeoutError, ConnectionError)
_RECHECK = (ContextOSHTTPError, URLError) + _NETWORK_ERRORS


class _Session:
    def __init__(self, run, on_event):
        self.run = run
        self.generation = run.executor_generation
        self.on_event = on_event
        self.failures = 0

    def check(self):
        if self.run.executor_generation != self.generation:
            raise RuntimeError("executor generation changed during workload renewal")

    def emit(self, kind, status=None):
        if self.on_event:
            event = {"event": kind, "run_id": self.run.run_id}
            if status:
                event.update(revision=status["current"]["revision"], expires_at=status["expires_at"])
                if status.get("quarantine"):
                    event["escalation_id"] = status["quarantine"]["escalation_id"]
            self.on_event(event)

    def delay(self, plan):
        action = plan["action"]
        if action == "stop":
            self.emit(plan["reason"])
            return None
        self.check()
        status = plan["workload"]
        if status["run_id"] != self.run.run_id or status["current"]["executor_generation"] != self.generation:
            raise RuntimeError("renewal schedule does not belong to this executor")
        if action == "wait" and 0 < plan["retry_after_ms"] <= 30_000:
            self.failures = 0
            return plan["retry_after_ms"] / 1000
        if action != "renew":
            raise ValueError("invalid workload schedule")
        self.previous = status["current"].copy()
        self.emit(plan["reason"], status)
        return 0

    def check_renewal(self, renewal):
        self.check()
        if renewal.get("previous") != self.previous:
            raise ValueError("verifier returned a different predecessor")

    def retry(self, error):
        if isinstance(error, ContextOSHTTPError):
            if error.status not in (429, 503) and error.code not in (
                    "workload_renewal_conflict", "workload_binding_changed"):
                raise error
        elif not isinstance(getattr(error, "reason", error), _NETWORK_ERRORS):
            raise error
        if self.failures >= 3:
            raise error
        self.emit("retry")
        self.failures += 1
        return random.uniform(0.25, 0.5) * 2 ** (self.failures - 1)

    def renewed(self, status):
        self.failures = 0
        self.emit("renewed", status)
        # A succession of unusually short proofs must not cause a tight loop.
        return 0.1


def maintain(run, verify, stop, on_event):
    session = _Session(run, on_event)
    while not stop.is_set():
        session.check()
        try:
            plan = run.workload_schedule()
            delay = session.delay(plan)
            if delay is None or stop.is_set():
                return
            if not delay:
                renewal = verify(plan["workload"])
                if stop.is_set():
                    return
                session.check_renewal(renewal)
                delay = session.renewed(run.renew_workload(renewal))
        except _RECHECK as error:
            delay = session.retry(error)
        if stop.wait(delay):
            return


async def maintain_async(run, verify, stop, on_event):
    session = _Session(run, on_event)
    while not stop.is_set():
        session.check()
        try:
            plan = await run.workload_schedule()
            delay = session.delay(plan)
            if delay is None or stop.is_set():
                return
            if not delay:
                renewal = await verify(plan["workload"])
                if stop.is_set():
                    return
                session.check_renewal(renewal)
                delay = session.renewed(await run.renew_workload(renewal))
        except _RECHECK as error:
            delay = session.retry(error)
        try:
            await asyncio.wait_for(stop.wait(), delay)
            return
        except asyncio.TimeoutError:
            pass
