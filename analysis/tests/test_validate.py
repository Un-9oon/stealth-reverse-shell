from __future__ import annotations

import contextlib
import io
import json
import tempfile
import unittest
from pathlib import Path

from analysis.telemetry import EventRecorder
from analysis.validate import main


class ValidateCliTests(unittest.TestCase):
    def setUp(self):
        self._tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self._tmp.cleanup)
        self.out = Path(self._tmp.name)

    def test_valid_recording_exits_zero(self):
        recorder = EventRecorder("run-good", self.out)
        self.addCleanup(recorder.close)
        session = recorder.new_session()
        session.begin_task()
        session.output_received(12)
        session.prompt_observed()
        session.end_task()
        session.close()

        stream = io.StringIO()
        with contextlib.redirect_stdout(stream):
            code = main([str(recorder.path), "--json"])
        self.assertEqual(code, 0)
        summary = json.loads(stream.getvalue())
        self.assertTrue(summary["valid"], summary)
        self.assertEqual(summary["events"], 6)
        self.assertEqual(summary["sessions"], 1)

    def test_unknown_field_is_reported(self):
        path = self.out / "events.jsonl"
        path.write_text(
            json.dumps(
                {
                    "schema_version": "ers.outcome.input.v1",
                    "run_id": "r",
                    "session_id": "s",
                    "event_id": "e000001",
                    "seq": 1,
                    "event_type": "SESSION_OPEN",
                    "t_rel_ms": 0,
                    "command": "whoami",
                }
            )
            + "\n",
            encoding="utf-8",
        )
        stream = io.StringIO()
        with contextlib.redirect_stdout(stream):
            code = main([str(path)])
        self.assertEqual(code, 1)
        self.assertIn("forbidden field", stream.getvalue())

    def test_malformed_json_is_reported(self):
        path = self.out / "events.jsonl"
        path.write_text("{not json}\n", encoding="utf-8")
        stream = io.StringIO()
        with contextlib.redirect_stdout(stream):
            code = main([str(path)])
        self.assertEqual(code, 1)
        self.assertIn("invalid JSON", stream.getvalue())


if __name__ == "__main__":
    unittest.main()
