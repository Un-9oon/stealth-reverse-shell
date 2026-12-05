from __future__ import annotations

import json
import tempfile
import unittest
from pathlib import Path

from analysis.evaluate import main, run_evaluation

ROOT = Path(__file__).resolve().parents[2]
EVENTS = ROOT / "analysis" / "lab" / "fixtures" / "synthetic_events.jsonl"
ORACLE = ROOT / "analysis" / "lab" / "oracle" / "synthetic_oracle.jsonl"


class PipelineTests(unittest.TestCase):
    def test_rules_pipeline_is_marked_synthetic(self):
        report = run_evaluation(EVENTS, ORACLE, model_name="rules")
        self.assertEqual(report["evidence_status"], "SYNTHETIC_FIXTURE_ONLY")
        self.assertEqual(report["total"], 6)
        self.assertEqual(len(report["predictions"]), 6)
        self.assertEqual(report["split"]["train_examples"] + report["split"]["test_examples"], 18)
        self.assertTrue(report["information_limit"])

    def test_logreg_pipeline_predictions_are_valid(self):
        report = run_evaluation(EVENTS, ORACLE, model_name="logreg")
        self.assertEqual(report["evidence_status"], "SYNTHETIC_FIXTURE_ONLY")
        for prediction in report["predictions"]:
            self.assertEqual(prediction["schema_version"], "ers.outcome.prediction.v1")
            self.assertIn(prediction["status"], {"PREDICTED", "ABSTAINED", "UNAVAILABLE", "INVALID_INPUT"})

    def test_cli_writes_report(self):
        with tempfile.TemporaryDirectory() as tmp:
            out = Path(tmp) / "report.json"
            code = main([
                "--events", str(EVENTS),
                "--oracle", str(ORACLE),
                "--model", "rules",
                "--out", str(out),
            ])
            self.assertEqual(code, 0)
            report = json.loads(out.read_text())
            self.assertEqual(report["evidence_status"], "SYNTHETIC_FIXTURE_ONLY")

    def test_bad_model_exits_with_error(self):
        with self.assertRaises(SystemExit) as context:
            main([
                "--events", str(EVENTS),
                "--oracle", str(ORACLE),
                "--model", "nope",
            ])
        self.assertNotEqual(context.exception.code, 0)


if __name__ == "__main__":
    unittest.main()
