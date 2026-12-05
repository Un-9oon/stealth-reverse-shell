"""Evaluation metrics for read-only outcome predictions.

The report keeps three things separate:

* **coverage** — how many tasks received a prediction at all;
* **risk** — error rate among covered tasks;
* **false success** — the costly failure mode where an incomplete or
  failed task is labelled complete.

Abstentions are never silently counted as correct.
"""

from __future__ import annotations

from dataclasses import dataclass
from typing import Optional, Sequence

from .dataset import Example
from .outcome import Outcome, Prediction, PredictionStatus

LABELS: tuple[Outcome, ...] = tuple(Outcome)


@dataclass(frozen=True)
class ClassMetrics:
    label: str
    precision: float
    recall: float
    f1: float
    support: int
    predicted: int

    def to_dict(self) -> dict[str, object]:
        return {
            "precision": round(self.precision, 4),
            "recall": round(self.recall, 4),
            "f1": round(self.f1, 4),
            "support": self.support,
            "predicted": self.predicted,
        }


def _safe_div(numerator: float, denominator: float) -> float:
    return numerator / denominator if denominator else 0.0


def confusion_matrix(
    y_true: Sequence[Outcome],
    y_pred: Sequence[Optional[Outcome]],
    labels: Sequence[Outcome] = LABELS,
) -> list[list[int]]:
    index = {label: i for i, label in enumerate(labels)}
    matrix = [[0 for _ in labels] for _ in labels]
    for truth, predicted in zip(y_true, y_pred):
        if predicted is None:
            continue
        matrix[index[truth]][index[predicted]] += 1
    return matrix


def class_metrics(
    y_true: Sequence[Outcome],
    y_pred: Sequence[Optional[Outcome]],
    labels: Sequence[Outcome] = LABELS,
) -> dict[str, ClassMetrics]:
    result: dict[str, ClassMetrics] = {}
    for label in labels:
        tp = sum(1 for t, p in zip(y_true, y_pred) if t == label and p == label)
        fp = sum(1 for t, p in zip(y_true, y_pred) if t != label and p == label)
        fn = sum(1 for t, p in zip(y_true, y_pred) if t == label and p != label)
        support = sum(1 for t in y_true if t == label)
        predicted = tp + fp
        precision = _safe_div(tp, tp + fp)
        recall = _safe_div(tp, tp + fn)
        f1 = _safe_div(2 * precision * recall, precision + recall)
        result[label.value] = ClassMetrics(
            label=label.value,
            precision=precision,
            recall=recall,
            f1=f1,
            support=support,
            predicted=predicted,
        )
    return result


def evaluate(
    examples: Sequence[Example],
    predictions: Sequence[Prediction],
) -> dict[str, object]:
    if len(examples) != len(predictions):
        raise ValueError("examples and predictions must have the same length")

    y_true = [example.label for example in examples]
    y_pred = [
        prediction.predicted_class if prediction.status is PredictionStatus.PREDICTED else None
        for prediction in predictions
    ]
    covered = [(truth, pred, prediction) for truth, pred, prediction in zip(y_true, y_pred, predictions)
               if pred is not None]

    matrix = confusion_matrix(y_true, y_pred)
    per_class = class_metrics(y_true, y_pred)
    covered_true = [truth for truth, _, _ in covered]
    covered_pred = [pred for _, pred, _ in covered]
    covered_metrics = class_metrics(covered_true, covered_pred)

    total = len(examples)
    complete = Outcome.EXECUTION_COMPLETE
    non_complete = sum(1 for truth in y_true if truth != complete)
    predicted_complete = sum(1 for pred in y_pred if pred == complete)
    false_success = sum(1 for truth, pred in zip(y_true, y_pred) if pred == complete and truth != complete)
    covered_errors = sum(1 for truth, pred in zip(y_true, y_pred) if pred is not None and truth != pred)

    covered_count = len(covered)
    status_counts: dict[str, int] = {}
    for prediction in predictions:
        status_counts[prediction.status.value] = status_counts.get(prediction.status.value, 0) + 1

    macro_f1 = _safe_div(
        sum(metrics.f1 for metrics in per_class.values()), len(per_class)
    )
    covered_macro_f1 = _safe_div(
        sum(metrics.f1 for metrics in covered_metrics.values()), len(covered_metrics)
    )
    accuracy = _safe_div(sum(1 for t, p in zip(y_true, y_pred) if p is not None and t == p), total)
    covered_accuracy = _safe_div(
        sum(1 for t, p in zip(y_true, y_pred) if p is not None and t == p), covered_count
    )

    calibration = calibration_bins(covered)
    curve = risk_coverage_curve(y_true, predictions)

    return {
        "total": total,
        "covered": covered_count,
        "coverage": round(_safe_div(covered_count, total), 4),
        "risk": round(_safe_div(covered_errors, covered_count), 4),
        "accuracy_overall": round(accuracy, 4),
        "accuracy_covered": round(covered_accuracy, 4),
        "macro_f1_overall": round(macro_f1, 4),
        "macro_f1_covered": round(covered_macro_f1, 4),
        "false_success_rate": round(_safe_div(false_success, non_complete), 4),
        "incorrect_success_claim_proportion": round(_safe_div(false_success, predicted_complete), 4),
        "status_counts": dict(sorted(status_counts.items())),
        "per_class": {name: metrics.to_dict() for name, metrics in per_class.items()},
        "confusion_matrix": {
            "labels": [label.value for label in LABELS],
            "rows_true_columns_predicted": matrix,
        },
        "calibration": calibration,
        "risk_coverage": curve,
        "information_limit": (
            "Predictions are estimates, not ground truth. Missing output does not prove "
            "failure; abstentions are excluded from covered accuracy."
        ),
    }


def calibration_bins(
    covered: Sequence[tuple[Outcome, Optional[Outcome], Prediction]],
    bins: int = 5,
) -> list[dict[str, object]]:
    buckets: list[list[tuple[float, bool]]] = [[] for _ in range(bins)]
    for truth, predicted, prediction in covered:
        confidence = prediction.confidence
        if confidence is None:
            continue
        index = min(bins - 1, max(0, int(confidence * bins)))
        buckets[index].append((confidence, truth == predicted))

    result: list[dict[str, object]] = []
    for index, values in enumerate(buckets):
        low = index / bins
        high = (index + 1) / bins
        if not values:
            result.append({"range": f"[{low:.1f},{high:.1f})", "count": 0,
                           "mean_confidence": None, "accuracy": None})
            continue
        result.append(
            {
                "range": f"[{low:.1f},{high:.1f})",
                "count": len(values),
                "mean_confidence": round(sum(value[0] for value in values) / len(values), 4),
                "accuracy": round(sum(1 for value in values if value[1]) / len(values), 4),
            }
        )
    return result


def risk_coverage_curve(
    y_true: Sequence[Outcome],
    predictions: Sequence[Prediction],
    thresholds: Sequence[float] = (0.0, 0.1, 0.2, 0.3, 0.4, 0.5, 0.6, 0.7, 0.8, 0.9),
) -> list[dict[str, object]]:
    rows: list[dict[str, object]] = []
    total = len(predictions)
    for threshold in thresholds:
        selected = [
            (truth, prediction)
            for truth, prediction in zip(y_true, predictions)
            if prediction.status is PredictionStatus.PREDICTED
            and prediction.confidence is not None
            and prediction.confidence >= threshold
        ]
        coverage = _safe_div(len(selected), total)
        risk = _safe_div(
            sum(1 for truth, prediction in selected if prediction.predicted_class != truth),
            len(selected),
        )
        rows.append(
            {
                "threshold": threshold,
                "coverage": round(coverage, 4),
                "risk": round(risk, 4),
            }
        )
    return rows
