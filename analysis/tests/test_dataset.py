from __future__ import annotations

import json
import tempfile
import unittest
from pathlib import Path

from analysis.dataset import (
    DatasetError,
    dataset_from_files,
    load_events,
    load_oracle,
    build_dataset,
)
from analysis.outcome import Outcome

ROOT = Path(__file__).resolve().parents[2]
EVENTS = ROOT / "analysis" / "lab" / "fixtures" / "synthetic_events.jsonl"
ORACLE = ROOT / "analysis" / "lab" / "oracle" / "synthetic_oracle.jsonl"


class DatasetTests(unittest.TestCase):
    def setUp(self):
        self.dataset = dataset_from_files(EVENTS, ORACLE)

    def test_join_produces_all_examples(self):
        self.assertEqual(len(self.dataset.examples), 18)
        self.assertEqual(self.dataset.windows_without_oracle, [])
        self.assertEqual(self.dataset.oracle_without_window, [])

    def test_summary_marks_synthetic(self):
        summary = self.dataset.summary()
        self.assertEqual(summary["examples"], 18)
        self.assertEqual(summary["sources"], {"synthetic": 18})
        self.assertEqual(summary["machines"], 3)
        self.assertEqual(summary["groups"], 6)
        self.assertEqual(summary["labels"][Outcome.EXECUTION_COMPLETE.value], 7)

    def test_missing_oracle_is_reported_not_fabricated(self):
        oracle = load_oracle(ORACLE)[:-1]
        dataset = build_dataset(load_events(EVENTS), oracle)
        self.assertEqual(len(dataset.examples), 17)
        self.assertEqual(len(dataset.windows_without_oracle), 1)

    def test_duplicate_oracle_rejected(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "oracle.jsonl"
            lines = ORACLE.read_text().splitlines()
            path.write_text(lines[0] + "\n" + lines[0] + "\n", encoding="utf-8")
            with self.assertRaises(DatasetError):
                load_oracle(path)

    def test_non_harmless_task_rejected(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "oracle.jsonl"
            record = json.loads(ORACLE.read_text().splitlines()[0])
            record["harmless_task"] = False
            path.write_text(json.dumps(record) + "\n", encoding="utf-8")
            with self.assertRaises(DatasetError):
                load_oracle(path)

    def test_unknown_oracle_field_rejected(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "oracle.jsonl"
            record = json.loads(ORACLE.read_text().splitlines()[0])
            record["command"] = "whoami"
            path.write_text(json.dumps(record) + "\n", encoding="utf-8")
            with self.assertRaises(DatasetError):
                load_oracle(path)


if __name__ == "__main__":
    unittest.main()
