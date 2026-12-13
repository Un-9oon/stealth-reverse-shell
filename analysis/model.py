"""Read-only classifiers: pure-Python logistic regression and optional GBT.

No model has execution or listener authority.  Training uses only the
fixed feature vector from :mod:`analysis.features`; labels come from the
separate oracle set.
"""

from __future__ import annotations

import math
import json
from dataclasses import dataclass
from pathlib import Path
from typing import Iterable, Sequence

from .dataset import Example
from .features import FEATURE_NAMES, TaskWindow, feature_vector
from .outcome import AbstainReason, Outcome, Prediction, PredictionStatus


class ModelUnavailable(RuntimeError):
    """Raised when an optional model backend is not installed."""


class ModelError(ValueError):
    """Raised for invalid training data or parameters."""


def _softmax(logits: Sequence[float]) -> list[float]:
    maximum = max(logits)
    exps = [math.exp(value - maximum) for value in logits]
    total = sum(exps)
    return [value / total for value in exps]


class Standardizer:
    """Fit mean/std on training data only, then reuse for test data."""

    def __init__(self) -> None:
        self.means: list[float] = []
        self.scales: list[float] = []

    def fit(self, rows: Sequence[Sequence[float]]) -> "Standardizer":
        if not rows:
            raise ModelError("cannot standardize an empty matrix")
        width = len(rows[0])
        self.means = [sum(row[j] for row in rows) / len(rows) for j in range(width)]
        self.scales = []
        for j in range(width):
            variance = sum((row[j] - self.means[j]) ** 2 for row in rows) / len(rows)
            self.scales.append(math.sqrt(variance) or 1.0)
        return self

    def transform(self, rows: Sequence[Sequence[float]]) -> list[list[float]]:
        return [
            [(value - self.means[j]) / self.scales[j] for j, value in enumerate(row)]
            for row in rows
        ]

    def transform_one(self, row: Sequence[float]) -> list[float]:
        return [(value - self.means[j]) / self.scales[j] for j, value in enumerate(row)]


class SoftmaxRegression:
    """Small multinomial logistic regression trained with full-batch GD."""

    def __init__(
        self,
        n_classes: int,
        *,
        learning_rate: float = 0.5,
        epochs: int = 600,
        l2: float = 1e-4,
        seed: int = 42,
    ) -> None:
        del seed  # deterministic initialisation at zero
        self.n_classes = n_classes
        self.learning_rate = learning_rate
        self.epochs = epochs
        self.l2 = l2
        self.weights: list[list[float]] = []
        self.biases: list[float] = []
        self.loss_history: list[float] = []

    def fit(self, rows: Sequence[Sequence[float]], labels: Sequence[int]) -> "SoftmaxRegression":
        if len(rows) != len(labels):
            raise ModelError("feature and label lengths differ")
        if not rows:
            raise ModelError("cannot fit on an empty matrix")
        n_features = len(rows[0])
        n_samples = len(rows)

        self.weights = [[0.0] * self.n_classes for _ in range(n_features)]
        self.biases = [0.0] * self.n_classes

        for _ in range(self.epochs):
            grad_w = [[0.0] * self.n_classes for _ in range(n_features)]
            grad_b = [0.0] * self.n_classes
            loss = 0.0

            for row, label in zip(rows, labels):
                logits = [
                    self.biases[k] + sum(self.weights[j][k] * row[j] for j in range(n_features))
                    for k in range(self.n_classes)
                ]
                probs = _softmax(logits)
                loss -= math.log(max(probs[label], 1e-12))
                for k in range(self.n_classes):
                    error = probs[k] - (1.0 if k == label else 0.0)
                    grad_b[k] += error
                    for j in range(n_features):
                        grad_w[j][k] += error * row[j]

            self.loss_history.append(loss / n_samples)
            for k in range(self.n_classes):
                self.biases[k] -= self.learning_rate * grad_b[k] / n_samples
                for j in range(n_features):
                    gradient = grad_w[j][k] / n_samples + self.l2 * self.weights[j][k]
                    self.weights[j][k] -= self.learning_rate * gradient
        return self

    def predict_proba(self, row: Sequence[float]) -> list[float]:
        logits = [
            self.biases[k] + sum(self.weights[j][k] * row[j] for j in range(len(row)))
            for k in range(self.n_classes)
        ]
        return _softmax(logits)


class SklearnGBT:
    """Optional gradient-boosted trees backend; never a hard dependency."""

    model_id = "gbt-v1"

    def __init__(self, *, seed: int = 42) -> None:
        try:
            from sklearn.ensemble import GradientBoostingClassifier
        except ImportError as exc:  # pragma: no cover - environment dependent
            raise ModelUnavailable(
                "gradient-boosted trees require scikit-learn: pip install scikit-learn"
            ) from exc
        self._model = GradientBoostingClassifier(random_state=seed)
        self.classes_: list[int] = []

    def fit(self, rows: Sequence[Sequence[float]], labels: Sequence[int]) -> "SklearnGBT":
        self._model.fit(rows, labels)
        self.classes_ = [int(value) for value in self._model.classes_]
        return self

    def predict_proba(self, row: Sequence[float]) -> list[float]:
        probs = self._model.predict_proba([list(row)])[0]
        return [float(value) for value in probs]


class ConstantClassifier:
    """Fallback when training data contains a single class."""

    def __init__(self, label: int, n_classes: int) -> None:
        self.label = label
        self.n_classes = n_classes

    def predict_proba(self, row: Sequence[float]) -> list[float]:
        del row
        probs = [0.0] * self.n_classes
        probs[self.label] = 1.0
        return probs


@dataclass
class TrainedClassifier:
    model_id: str
    classes: tuple[Outcome, ...]
    scaler: Standardizer
    classifier: object
    threshold: float = 0.45

    def predict(self, window: TaskWindow) -> Prediction:
        vector = feature_vector(window)
        scaled = self.scaler.transform_one(vector)
        probs = self.classifier.predict_proba(scaled)  # type: ignore[attr-defined]
        if not probs:
            raise ModelError("classifier returned no probabilities")
        best = max(range(len(probs)), key=lambda index: probs[index])
        confidence = float(probs[best])
        evidence = window.evidence_ids

        if confidence < self.threshold:
            return Prediction(
                model_id=self.model_id,
                task_id=window.task_id,
                window_id=window.window_id,
                status=PredictionStatus.ABSTAINED,
                abstain_reason=AbstainReason.LOW_CONFIDENCE,
                evidence_event_ids=evidence,
            )

        return Prediction(
            model_id=self.model_id,
            task_id=window.task_id,
            window_id=window.window_id,
            status=PredictionStatus.PREDICTED,
            predicted_class=self.classes[best],
            confidence=min(max(confidence, 0.0), 1.0),
            evidence_event_ids=evidence,
        )

    def model_card(self) -> dict[str, object]:
        return {
            "model_id": self.model_id,
            "classes": [label.value for label in self.classes],
            "features": list(FEATURE_NAMES),
            "threshold": self.threshold,
            "backend": type(self.classifier).__name__,
        }

    def save(self, path: str | Path) -> None:
        """Save a portable artifact for prediction-only demo runs.

        Logistic regression and the constant fallback are intentionally
        supported.  The optional sklearn backend is kept training-only until
        an explicit, versioned serialization format is selected.
        """
        if isinstance(self.classifier, SoftmaxRegression):
            classifier = {
                "kind": "softmax-regression",
                "n_classes": self.classifier.n_classes,
                "weights": self.classifier.weights,
                "biases": self.classifier.biases,
            }
        elif isinstance(self.classifier, ConstantClassifier):
            classifier = {
                "kind": "constant",
                "label": self.classifier.label,
                "n_classes": self.classifier.n_classes,
            }
        else:
            raise ModelError("portable artifacts currently support logreg only")
        artifact = {
            "schema_version": "ers.outcome.model.v1",
            "model_id": self.model_id,
            "classes": [label.value for label in self.classes],
            "features": list(FEATURE_NAMES),
            "threshold": self.threshold,
            "scaler": {"means": self.scaler.means, "scales": self.scaler.scales},
            "classifier": classifier,
        }
        Path(path).write_text(json.dumps(artifact, indent=2, sort_keys=True) + "\n", encoding="utf-8")

    @classmethod
    def load(cls, path: str | Path) -> "TrainedClassifier":
        try:
            artifact = json.loads(Path(path).read_text(encoding="utf-8"))
        except (OSError, json.JSONDecodeError) as exc:
            raise ModelError(f"cannot load model artifact {path}: {exc}") from exc
        if artifact.get("schema_version") != "ers.outcome.model.v1":
            raise ModelError("unsupported model artifact schema")
        if artifact.get("features") != list(FEATURE_NAMES):
            raise ModelError("model artifact features do not match this analysis version")
        classes = tuple(Outcome(value) for value in artifact.get("classes", []))
        scaler_data = artifact.get("scaler", {})
        scaler = Standardizer()
        scaler.means = [float(value) for value in scaler_data.get("means", [])]
        scaler.scales = [float(value) for value in scaler_data.get("scales", [])]
        if len(scaler.means) != len(FEATURE_NAMES) or len(scaler.scales) != len(FEATURE_NAMES):
            raise ModelError("invalid scaler in model artifact")
        data = artifact.get("classifier", {})
        if data.get("kind") == "softmax-regression":
            classifier: object = SoftmaxRegression(int(data["n_classes"]))
            classifier.weights = [[float(value) for value in row] for row in data["weights"]]
            classifier.biases = [float(value) for value in data["biases"]]
        elif data.get("kind") == "constant":
            classifier = ConstantClassifier(int(data["label"]), int(data["n_classes"]))
        else:
            raise ModelError("unsupported classifier in model artifact")
        if not classes or len(classes) != len(classifier.biases if isinstance(classifier, SoftmaxRegression) else range(classifier.n_classes)):
            raise ModelError("invalid classes in model artifact")
        return cls(
            model_id=str(artifact.get("model_id", "unknown")),
            classes=classes,
            scaler=scaler,
            classifier=classifier,
            threshold=float(artifact.get("threshold", 0.45)),
        )


def train_classifier(
    name: str,
    examples: Iterable[Example],
    *,
    threshold: float = 0.45,
    seed: int = 42,
) -> TrainedClassifier:
    examples = list(examples)
    if not examples:
        raise ModelError("cannot train on an empty dataset")
    if not 0.0 <= threshold <= 1.0:
        raise ModelError("threshold must be in [0, 1]")

    labels = sorted({example.label for example in examples}, key=lambda value: value.value)
    label_to_index = {label: index for index, label in enumerate(labels)}
    rows = [feature_vector(example.window) for example in examples]
    targets = [label_to_index[example.label] for example in examples]
    scaler = Standardizer().fit(rows)
    scaled = scaler.transform(rows)

    if len(labels) == 1:
        classifier: object = ConstantClassifier(targets[0], len(labels))
    elif name == "logreg":
        classifier = SoftmaxRegression(len(labels), seed=seed).fit(scaled, targets)
    elif name in {"gbt", "gradient-boosting"}:
        classifier = SklearnGBT(seed=seed).fit(scaled, targets)
    else:
        raise ModelError(f"unknown model {name!r}; choose logreg or gbt")

    model_id = "logreg-v1" if name == "logreg" else ("gbt-v1" if len(labels) > 1 else "constant-v1")
    return TrainedClassifier(
        model_id=model_id,
        classes=tuple(labels),
        scaler=scaler,
        classifier=classifier,
        threshold=threshold,
    )
