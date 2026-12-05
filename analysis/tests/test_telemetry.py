from __future__ import annotations

import json
import os
import tempfile
import unittest
from pathlib import Path

from analysis.schema import validate_sequence
from analysis.telemetry import (
    EventRecorder,
    NullSession,
    TelemetryError,
)


class TelemetryTests(unittest.TestCase):
    def setUp(self):
        self._tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self._tmp.cleanup)
        self.out = Path(self._tmp.name)

    def read_events(self, recorder: EventRecorder):
        lines = recorder.path.read_text(encoding="utf-8").splitlines()
        return [json.loads(line) for line in lines if line.strip()]

    def test_records_a_well_formed_session(self):
        recorder = EventRecorder("run-test", self.out)
        self.addCleanup(recorder.close)
        session = recorder.new_session()
        session.begin_task()
        session.command_dispatched()
        session.output_received(24)
        session.prompt_observed()
        session.end_task()
        session.close()

        events = self.read_events(recorder)
        self.assertEqual(len(events), 7)
        self.assertEqual(events[0]["event_type"], "SESSION_OPEN")
        self.assertEqual(events[1]["event_type"], "TASK_START")
        self.assertEqual(events[2]["event_type"], "COMMAND_DISPATCHED")
        self.assertEqual(events[3]["event_type"], "OUTPUT_RECEIVED")
        self.assertEqual(events[3]["output_size_bucket"], "16-64")
        self.assertEqual(events[4]["event_type"], "PROMPT_OBSERVED")
        self.assertEqual(events[5]["event_type"], "TASK_END")
        self.assertEqual(events[6]["event_type"], "SESSION_CLOSE")
        self.assertEqual(validate_sequence(events), [])

    def test_timestamps_are_non_decreasing(self):
        recorder = EventRecorder("run-time", self.out)
        self.addCleanup(recorder.close)
        session = recorder.new_session()
        for _ in range(20):
            session.command_dispatched()
        events = self.read_events(recorder)
        times = [e["t_rel_ms"] for e in events]
        self.assertEqual(times, sorted(times))

    def test_default_ids_are_stable_and_opaque(self):
        recorder = EventRecorder("run-ids", self.out)
        self.addCleanup(recorder.close)
        session = recorder.new_session()
        self.assertEqual(session.session_id, "s0001")
        self.assertEqual(session.begin_task(), "t0001")
        events = self.read_events(recorder)
        self.assertEqual(events[1]["task_id"], "t0001")
        self.assertEqual(events[1]["window_id"], "t0001")

    def test_close_is_idempotent(self):
        recorder = EventRecorder("run-close", self.out)
        self.addCleanup(recorder.close)
        session = recorder.new_session()
        session.close()
        session.close()
        events = self.read_events(recorder)
        self.assertEqual([e["event_type"] for e in events], ["SESSION_OPEN", "SESSION_CLOSE"])

    def test_begin_task_closes_previous_window(self):
        recorder = EventRecorder("run-window", self.out)
        self.addCleanup(recorder.close)
        session = recorder.new_session()
        first = session.begin_task()
        second = session.begin_task()
        self.assertNotEqual(first, second)
        types = [e["event_type"] for e in self.read_events(recorder)]
        self.assertEqual(
            types,
            ["SESSION_OPEN", "TASK_START", "TASK_END", "TASK_START"],
        )

    def test_rejects_invalid_identifier(self):
        recorder = EventRecorder("run-bad", self.out)
        self.addCleanup(recorder.close)
        with self.assertRaises(TelemetryError):
            recorder.new_session("has space")

    def test_rejects_negative_output(self):
        recorder = EventRecorder("run-neg", self.out)
        self.addCleanup(recorder.close)
        session = recorder.new_session()
        with self.assertRaises(TelemetryError):
            session.output_received(-1)

    def test_file_permissions_are_private(self):
        if os.name != "posix":
            self.skipTest("POSIX permissions only")
        recorder = EventRecorder("run-mode", self.out)
        self.addCleanup(recorder.close)
        self.assertEqual(recorder.path.stat().st_mode & 0o777, 0o600)

    def test_event_ids_are_unique_across_sessions(self):
        recorder = EventRecorder("run-uniq", self.out)
        self.addCleanup(recorder.close)
        recorder.new_session().close()
        recorder.new_session().close()
        ids = [e["event_id"] for e in self.read_events(recorder)]
        self.assertEqual(len(ids), len(set(ids)))
        self.assertEqual(validate_sequence(self.read_events(recorder)), [])

    def test_null_session_is_a_noop(self):
        session = NullSession()
        session.begin_task()
        session.command_dispatched()
        session.output_received(10)
        session.prompt_observed()
        session.error()
        session.close()


if __name__ == "__main__":
    unittest.main()
