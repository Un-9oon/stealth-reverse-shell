from __future__ import annotations

import unittest
from pathlib import Path

from analysis.dataset import load_events
from analysis.features import build_windows
from analysis.outcome import Outcome, PredictionStatus
from analysis.rules import MajorityBaseline, RuleBaseline

ROOT = Path(__file__).resolve().parents[2]
EVENTS = ROOT / "analysis" / "lab" / "fixtures" / "synthetic_events.jsonl"


class RuleTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.windows = {(w.session_id, w.task_id): w for w in build_windows(load_events(EVENTS))}
        cls.rules = RuleBaseline()

    def test_complete(self):
        prediction = self.rules.predict(self.windows[("s0001", "t0001")])
        self.assertEqual(prediction.status, PredictionStatus.PREDICTED)
        self.assertEqual(prediction.predicted_class, Outcome.EXECUTION_COMPLETE)
        self.assertGreater(prediction.confidence, 0.5)
        prediction.validate()

    def test_incomplete(self):
        prediction = self.rules.predict(self.windows[("s0001", "t0003")])
        self.assertEqual(prediction.predicted_class, Outcome.OUTPUT_INCOMPLETE)
        prediction.validate()

    def test_failure_is_not_inferred(self):
        prediction = self.rules.predict(self.windows[("s0002", "t0002")])
        self.assertEqual(prediction.status, PredictionStatus.ABSTAINED)

    def test_inconclusive_abstains(self):
        prediction = self.rules.predict(self.windows[("s0002", "t0003")])
        self.assertEqual(prediction.status, PredictionStatus.ABSTAINED)
        prediction.validate()

    def test_prediction_dict_has_schema(self):
        data = self.rules.predict(self.windows[("s0001", "t0001")]).to_dict()
        self.assertEqual(data["schema_version"], "ers.outcome.prediction.v1")
        self.assertEqual(data["model_id"], "rules-v1")
        self.assertTrue(data["evidence_event_ids"])


if __name__ == "__main__":
    unittest.main()
