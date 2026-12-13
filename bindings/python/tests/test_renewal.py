"""Same-leaf scheduler behavior without a clock or network dependency."""
import asyncio
import threading
import unittest
from urllib.error import URLError
from unittest.mock import AsyncMock, Mock

from contextos.client import ContextOSHTTPError, Run
from contextos.aio import AsyncRun


def plan(action="renew", reason="expiring"):
    return {"action": action, "reason": reason, "retry_after_ms": 1,
            "workload": {"run_id": "r", "current": {"revision": 2, "executor_generation": 8},
                         "expires_at": "2026-12-11T12:00:00Z"}}


def renewal(status):
    return {"previous": status["current"], "proof": {"signature": "private"}}


class Maintenance(unittest.TestCase):
    def setUp(self):
        self.client = Mock()
        self.run = Run(self.client, "r", "t", 8, [])

    def test_fresh_schedule_after_lost_response(self):
        self.client.request.side_effect = [plan(), plan("wait", "scheduled"), plan("stop", "run_not_running")]
        self.client.renew_workload.side_effect = URLError(ConnectionResetError())
        events = []
        stop = Mock()
        stop.is_set.return_value = stop.wait.return_value = False
        self.run.maintain_workload(renewal, stop=stop, on_event=events.append)
        self.client.request.assert_called_with("GET", "/v1/runs/r/workload/schedule", generation=8)
        self.client.renew_workload.assert_called_once()
        self.assertEqual([e["event"] for e in events], ["expiring", "retry", "run_not_running"])
        self.assertNotIn("private", str(events))

    def test_late_renewal_identifies_the_hold_without_exporting_evidence(self):
        self.client.request.return_value = plan(reason="expired")
        self.client.renew_workload.return_value = {
            **plan()["workload"], "current": {"revision": 3, "executor_generation": 8},
            "quarantine": {"escalation_id": "wq_1", "reason": "private"},
        }
        stop = threading.Event()
        events = []

        def observe(event):
            events.append(event)
            if event["event"] == "renewed":
                stop.set()

        self.run.maintain_workload(renewal, stop=stop, on_event=observe)
        self.assertNotIn("escalation_id", events[0])
        self.assertEqual(events[1]["escalation_id"], "wq_1")
        self.assertNotIn("private", str(events))

    def test_verifier_cannot_switch_predecessor(self):
        self.client.request.return_value = plan()
        with self.assertRaises(ValueError):
            self.run.maintain_workload(lambda s: {"previous": {}}, stop=threading.Event())
        self.client.renew_workload.assert_not_called()

    def test_callback_cannot_mutate_the_scheduled_reference(self):
        self.client.request.return_value = plan()

        def mutate(status):
            status["current"]["revision"] += 1
            return renewal(status)

        with self.assertRaises(ValueError):
            self.run.maintain_workload(mutate, stop=threading.Event())
        self.client.renew_workload.assert_not_called()

    def test_stale_executor_stops_before_sending(self):
        self.client.request.return_value = plan()

        def takeover(status):
            self.run.executor_generation += 1
            return renewal(status)

        with self.assertRaisesRegex(RuntimeError, "generation changed"):
            self.run.maintain_workload(takeover, stop=threading.Event())
        self.client.renew_workload.assert_not_called()

    def test_refusals_propagate_and_transient_retries_are_bounded(self):
        stop = Mock()
        stop.is_set.return_value = stop.wait.return_value = False
        for code, count in [(403, 1), (503, 4)]:
            self.client.request.reset_mock()
            self.client.request.side_effect = ContextOSHTTPError(code, "refused", "test")
            with self.assertRaises(ContextOSHTTPError):
                self.run.maintain_workload(renewal, stop=stop)
            self.assertEqual(self.client.request.call_count, count)


class AsyncMaintenance(unittest.IsolatedAsyncioTestCase):
    async def test_stop_during_verification_prevents_the_write(self):
        run = AsyncRun(Run(Mock(), "r", "t", 8, []))
        run.workload_schedule = AsyncMock(return_value=plan())
        run.renew_workload = AsyncMock()
        stop = asyncio.Event()

        async def verify(status):
            stop.set()
            return renewal(status)

        await run.maintain_workload(verify, stop=stop)
        run.renew_workload.assert_not_called()

    async def test_async_refresh_emits_redacted_receipt_and_exits(self):
        run = AsyncRun(Run(Mock(), "r", "t", 8, []))
        run.workload_schedule = AsyncMock(side_effect=[plan("wait"), plan(reason="expired")])
        run.renew_workload = AsyncMock(return_value=plan()["workload"])
        stop = asyncio.Event()
        events = []

        def observe(event):
            events.append(event)
            if event["event"] == "renewed":
                stop.set()

        await run.maintain_workload(AsyncMock(side_effect=renewal), stop=stop, on_event=observe)
        self.assertEqual([e["event"] for e in events], ["expired", "renewed"])
        self.assertNotIn("private", str(events))
        run.renew_workload.assert_awaited_once()
