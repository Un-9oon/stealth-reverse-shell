#!/usr/bin/env python3
"""Generate deterministic, clearly-labelled synthetic fixtures.

These fixtures exist to prove the pipeline and the tests.  They are not
real lab evidence and must never be reported as measured model
performance.  Every oracle record carries ``source: synthetic`` and
``harmless_task: true``.

Run from the repository root::

    python3 analysis/lab/make_synthetic.py
"""

from __future__ import annotations

import json
import sys
from pathlib import Path

PROJECT_ROOT = Path(__file__).resolve().parents[2]
if str(PROJECT_ROOT) not in sys.path:
    sys.path.insert(0, str(PROJECT_ROOT))

from analysis.schema import SCHEMA_VERSION, bucket_for

RUN_ID = "synthetic-2026-11"
PERIOD = "2026-11"
ROOT = Path(__file__).resolve().parent

SESSIONS = (
    ("s0001", "lab-linux-01", "linux", ("complete", "complete", "incomplete")),
    ("s0002", "lab-linux-01", "linux", ("incomplete", "failed", "inconclusive")),
    ("s0003", "lab-linux-02", "linux", ("complete", "failed", "incomplete")),
    ("s0004", "lab-win-01", "windows", ("complete", "complete", "failed")),
    ("s0005", "lab-win-01", "windows", ("inconclusive", "incomplete", "complete")),
    ("s0006", "lab-linux-02", "linux", ("failed", "complete", "inconclusive")),
)

LABELS = {
    "complete": "EXECUTION_COMPLETE",
    "incomplete": "OUTPUT_INCOMPLETE",
    "failed": "EXECUTION_FAILED",
    "inconclusive": "INCONCLUSIVE",
}


class Writer:
    def __init__(self) -> None:
        self.event_counter = 0
        self.seq: dict[str, int] = {}
        self.events: list[dict] = []
        self.oracle: list[dict] = []

    def emit(self, session_id, task_id, window_id, t_ms, event_type, **fields):
        self.event_counter += 1
        sequence = self.seq.get(session_id, 0)
        self.seq[session_id] = sequence + 1
        event = {
            "schema_version": SCHEMA_VERSION,
            "run_id": RUN_ID,
            "session_id": session_id,
            "task_id": task_id,
            "window_id": window_id,
            "event_id": f"e{self.event_counter:06d}",
            "seq": sequence,
            "event_type": event_type,
            "t_rel_ms": t_ms,
            "output_bytes": None,
            "output_size_bucket": None,
            "prompt_seen": None,
            "socket_closed": None,
            "output_started": None,
            "output_ended": None,
            "error_class": None,
        }
        event.update(fields)
        if event["output_bytes"] is not None:
            event["output_size_bucket"] = bucket_for(event["output_bytes"]).value
        self.events.append(event)

    def add_task(self, session_id, task_id, pattern, t0):
        self.emit(session_id, task_id, task_id, t0, "TASK_START")
        self.emit(session_id, task_id, task_id, t0 + 50, "COMMAND_DISPATCHED")

        if pattern == "complete":
            self.emit(session_id, task_id, task_id, t0 + 120, "OUTPUT_RECEIVED",
                      output_bytes=120, output_started=True)
            self.emit(session_id, task_id, task_id, t0 + 180, "PROMPT_OBSERVED",
                      prompt_seen=True, output_ended=True)
            self.emit(session_id, task_id, task_id, t0 + 200, "TASK_END",
                      socket_closed=False)
        elif pattern == "incomplete":
            self.emit(session_id, task_id, task_id, t0 + 120, "OUTPUT_RECEIVED",
                      output_bytes=30, output_started=True)
            self.emit(session_id, task_id, task_id, t0 + 220, "TASK_END",
                      socket_closed=True)
        elif pattern == "failed":
            self.emit(session_id, task_id, task_id, t0 + 120, "ERROR", error_class="IO")
            self.emit(session_id, task_id, task_id, t0 + 220, "TASK_END",
                      socket_closed=True)
        elif pattern == "inconclusive":
            self.emit(session_id, task_id, task_id, t0 + 220, "TASK_END",
                      socket_closed=True)
        else:  # pragma: no cover - generator invariant
            raise ValueError(pattern)

        self.oracle.append(
            {
                "run_id": RUN_ID,
                "session_id": session_id,
                "task_id": task_id,
                "label": LABELS[pattern],
                "machine_id": self._machine[session_id],
                "os": self._os[session_id],
                "collection_period": PERIOD,
                "source": "synthetic",
                "harmless_task": True,
                "notes": "deterministic synthetic fixture; not measured evidence",
            }
        )

    def write(self) -> None:
        self._machine = {session_id: machine for session_id, machine, _, _ in SESSIONS}
        self._os = {session_id: os_name for session_id, _, os_name, _ in SESSIONS}

        for session_id, _machine, _os_name, patterns in SESSIONS:
            self.emit(session_id, None, None, 0, "SESSION_OPEN")
            for index, pattern in enumerate(patterns, start=1):
                self.add_task(session_id, f"t{index:04d}", pattern, index * 1000)
            self.emit(session_id, None, None, 9000, "SESSION_CLOSE", socket_closed=True)

        events_path = ROOT / "fixtures" / "synthetic_events.jsonl"
        oracle_path = ROOT / "oracle" / "synthetic_oracle.jsonl"
        events_path.parent.mkdir(parents=True, exist_ok=True)
        oracle_path.parent.mkdir(parents=True, exist_ok=True)
        events_path.write_text(
            "".join(json.dumps(event, sort_keys=True) + "\n" for event in self.events),
            encoding="utf-8",
        )
        oracle_path.write_text(
            "".join(json.dumps(record, sort_keys=True) + "\n" for record in self.oracle),
            encoding="utf-8",
        )
        print(f"wrote {len(self.events)} events -> {events_path}")
        print(f"wrote {len(self.oracle)} oracle records -> {oracle_path}")


if __name__ == "__main__":
    Writer().write()
