from __future__ import annotations

import unittest
from pathlib import Path

from analysis.dataset import dataset_from_files
from analysis.metrics import evaluate
from analysis.model import ModelError, ModelUnavailable, SoftmaxRegression, Standardizer, train_classifier
from analysis.outcome import PredictionStatus
from analysis.split import grouped_split

ROOT = Path(__file__).resolve().parents[2]
EVENTS = ROOT / "analysis" / "lab" / "fixtures" / "synthetic_events.jsonl"
ORACLE = ROOT / "analysis" / "lab" / "oracle" / "synthetic_oracle.jsonl"


class ModelTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.examples = dataset_from_files(EVENTS, ORACLE).examples
        cls.split = grouped_split(cls.examples, test_size=0.3, seed=42)

    def test_logreg_predicts_with_valid_schema(self):
        model = train_classifier("logreg", self.split.train)
        predictions = [model.predict(example.window) for example in self.split.test]
        self.assertEqual(len(predictions), len(self.split.test))
        for prediction in predictions:
            prediction.validate()
        report = evaluate(list(self.split.test), predictions)
        self.assertGreaterEqual(report["coverage"], 0.5)
        self.assertGreaterEqual(report["accuracy_covered"], 0.5)

    def test_probabilities_are_normalised(self):
        model = train_classifier("logreg", self.split.train)
        vector = [0.0] * len(model.scaler.means)
        scaled = model.scaler.transform_one(vector)
        probs = model.classifier.predict_proba(scaled)
        self.assertAlmostEqual(sum(probs), 1.0, places=6)
        self.assertTrue(all(0.0 <= value <= 1.0 for value in probs))

    def test_unknown_model_rejected(self):
        with self.assertRaises(ModelError):
            train_classifier("nope", self.split.train)

    def test_empty_training_rejected(self):
        with self.assertRaises(ModelError):
            train_classifier("logreg", [])

    def test_standardizer_handles_zero_variance(self):
        scaler = Standardizer().fit([[1.0, 2.0], [1.0, 4.0]])
        transformed = scaler.transform([[1.0, 2.0]])
        self.assertEqual(transformed[0][0], 0.0)

    def test_softmax_regression_is_deterministic(self):
        rows = [[0.0], [1.0], [2.0], [3.0]]
        labels = [0, 0, 1, 1]
        first = SoftmaxRegression(2, epochs=50).fit(rows, labels)
        second = SoftmaxRegression(2, epochs=50).fit(rows, labels)
        self.assertEqual(first.weights, second.weights)

    def test_gbt_is_optional(self):
        try:
            model = train_classifier("gbt", self.split.train)
        except ModelUnavailable:
            self.skipTest("scikit-learn not installed")
        predictions = [model.predict(example.window) for example in self.split.test]
        for prediction in predictions:
            prediction.validate()


if __name__ == "__main__":
    unittest.main()
