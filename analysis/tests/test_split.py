from __future__ import annotations

import unittest
from pathlib import Path

from analysis.dataset import dataset_from_files
from analysis.split import SplitError, grouped_split, leave_one_group_out

ROOT = Path(__file__).resolve().parents[2]
EVENTS = ROOT / "analysis" / "lab" / "fixtures" / "synthetic_events.jsonl"
ORACLE = ROOT / "analysis" / "lab" / "oracle" / "synthetic_oracle.jsonl"


class SplitTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.examples = dataset_from_files(EVENTS, ORACLE).examples

    def test_groups_are_disjoint(self):
        split = grouped_split(self.examples, test_size=0.3, seed=42)
        self.assertEqual(len(split.train) + len(split.test), 18)
        self.assertEqual(len(split.test_groups), 2)
        self.assertEqual(len(split.train_groups), 4)
        split.assert_disjoint()

    def test_same_seed_is_deterministic(self):
        first = grouped_split(self.examples, test_size=0.3, seed=7)
        second = grouped_split(self.examples, test_size=0.3, seed=7)
        self.assertEqual(first.test_groups, second.test_groups)

    def test_different_seed_can_change_split(self):
        first = grouped_split(self.examples, test_size=0.3, seed=1)
        second = grouped_split(self.examples, test_size=0.3, seed=3)
        self.assertNotEqual(first.test_groups, second.test_groups)

    def test_too_few_groups_rejected(self):
        with self.assertRaises(SplitError):
            grouped_split(self.examples[:1], test_size=0.3)

    def test_leave_one_group_out(self):
        folds = leave_one_group_out(self.examples)
        self.assertEqual(len(folds), 6)
        for train, test, group in folds:
            self.assertTrue(all(example.group_id == group for example in test))
            self.assertTrue(all(example.group_id != group for example in train))


if __name__ == "__main__":
    unittest.main()
