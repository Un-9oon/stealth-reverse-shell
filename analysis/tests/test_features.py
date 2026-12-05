from __future__ import annotations

import unittest
from pathlib import Path

from analysis.dataset import load_events
from analysis.features import FEATURE_NAMES, FeatureError, build_windows, extract_features, feature_vector

ROOT = Path(__file__).resolve().parents[2]
EVENTS = ROOT / "analysis" / "lab" / "fixtures" / "synthetic_events.jsonl"


class FeatureTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.events = load_events(EVENTS)
        cls.windows = build_windows(cls.events)
        cls.by_task = {(w.session_id, w.task_id): w for w in cls.windows}

    def test_windows_exclude_session_level_events(self):
        self.assertEqual(len(self.windows), 18)
        self.assertTrue(all(w.task_id.startswith("t") for w in self.windows))

    def test_complete_window_features(self):
        window = self.by_task[("s0001", "t0001")]
        features = extract_features(window)
        self.assertEqual(features["output_events"], 1.0)
        self.assertEqual(features["output_bytes_total"], 120.0)
        self.assertEqual(features["prompt_seen"], 1.0)
        self.assertEqual(features["socket_closed"], 0.0)
        self.assertEqual(features["bucket_65_256"], 1.0)

    def test_incomplete_window_features(self):
        window = self.by_task[("s0001", "t0003")]
        features = extract_features(window)
        self.assertEqual(features["output_bytes_total"], 30.0)
        self.assertEqual(features["prompt_seen"], 0.0)
        self.assertEqual(features["socket_closed"], 1.0)
        self.assertEqual(features["bucket_16_64"], 1.0)

    def test_vector_is_fixed_width(self):
        vector = feature_vector(self.windows[0])
        self.assertEqual(len(vector), len(FEATURE_NAMES))
        self.assertIn("error_io", FEATURE_NAMES)

    def test_invalid_event_is_rejected(self):
        bad = [dict(self.events[0])]
        bad[0]["command"] = "whoami"
        with self.assertRaises(FeatureError):
            build_windows(bad)

    def test_multiple_window_ids_are_rejected(self):
        events = [e for e in self.events if e.get("task_id") == "t0001" and e["session_id"] == "s0001"]
        events[0] = dict(events[0], window_id="other")
        with self.assertRaises(FeatureError):
            build_windows(events)


if __name__ == "__main__":
    unittest.main()
