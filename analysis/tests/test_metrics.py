from __future__ import annotations

import unittest

from analysis.metrics import class_metrics, confusion_matrix, risk_coverage_curve
from analysis.outcome import Outcome, Prediction, PredictionStatus


def prediction(label: Outcome, confidence: float, status=PredictionStatus.PREDICTED) -> Prediction:
    return Prediction(
        model_id="test-v1",
        task_id="t1",
        window_id="w1",
        status=status,
        predicted_class=label if status is PredictionStatus.PREDICTED else None,
        confidence=confidence if status is PredictionStatus.PREDICTED else None,
        evidence_event_ids=("e000001",),
    )


class MetricTests(unittest.TestCase):
    def test_confusion_matrix_ignores_abstentions(self):
        matrix = confusion_matrix(
            [Outcome.EXECUTION_COMPLETE, Outcome.EXECUTION_FAILED],
            [Outcome.EXECUTION_COMPLETE, None],
        )
        self.assertEqual(matrix[0][0], 1)
        self.assertEqual(matrix[1][1], 0)
        self.assertEqual(sum(sum(row) for row in matrix), 1)

    def test_class_metrics(self):
        metrics = class_metrics(
            [Outcome.EXECUTION_COMPLETE, Outcome.EXECUTION_FAILED],
            [Outcome.EXECUTION_COMPLETE, Outcome.EXECUTION_COMPLETE],
        )
        complete = metrics[Outcome.EXECUTION_COMPLETE.value]
        self.assertEqual(complete.precision, 0.5)
        self.assertEqual(complete.recall, 1.0)
        self.assertEqual(complete.support, 1)

    def test_risk_coverage_curve(self):
        curve = risk_coverage_curve(
            [Outcome.EXECUTION_COMPLETE, Outcome.EXECUTION_FAILED],
            [prediction(Outcome.EXECUTION_COMPLETE, 0.9),
             prediction(Outcome.EXECUTION_COMPLETE, 0.3)],
            thresholds=(0.0, 0.5, 0.8),
        )
        self.assertEqual(curve[0]["coverage"], 1.0)
        self.assertEqual(curve[1]["coverage"], 0.5)
        self.assertEqual(curve[2]["coverage"], 0.5)
        self.assertAlmostEqual(curve[2]["risk"], 0.0)

    def test_abstained_predictions_are_not_coverage(self):
        curve = risk_coverage_curve(
            [Outcome.EXECUTION_COMPLETE],
            [prediction(Outcome.EXECUTION_COMPLETE, 0.0,
                        status=PredictionStatus.ABSTAINED)],
            thresholds=(0.0,),
        )
        self.assertEqual(curve[0]["coverage"], 0.0)


if __name__ == "__main__":
    unittest.main()
