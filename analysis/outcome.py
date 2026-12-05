"""Outcome labels, prediction statuses and the prediction contract.

Ground truth and predictions are deliberately different types:
``Outcome`` is a reviewed label from a lab fixture, while ``Prediction``
is a read-only estimate with a status, confidence and evidence
references.  A prediction is never converted into an outcome.
"""

from __future__ import annotations

import math
from dataclasses import dataclass, field
from enum import Enum
from typing import Any, Optional

PREDICTION_SCHEMA_VERSION = "ers.outcome.prediction.v1"


class Outcome(str, Enum):
    EXECUTION_COMPLETE = "EXECUTION_COMPLETE"
    OUTPUT_INCOMPLETE = "OUTPUT_INCOMPLETE"
    EXECUTION_FAILED = "EXECUTION_FAILED"
    INCONCLUSIVE = "INCONCLUSIVE"


class PredictionStatus(str, Enum):
    PREDICTED = "PREDICTED"
    ABSTAINED = "ABSTAINED"
    UNAVAILABLE = "UNAVAILABLE"
    INVALID_INPUT = "INVALID_INPUT"


class AbstainReason(str, Enum):
    INSUFFICIENT_EVIDENCE = "INSUFFICIENT_EVIDENCE"
    LOW_CONFIDENCE = "LOW_CONFIDENCE"
    AMBIGUOUS = "AMBIGUOUS"
    MODEL_UNAVAILABLE = "MODEL_UNAVAILABLE"
    INVALID_INPUT = "INVALID_INPUT"


class PredictionError(ValueError):
    """Raised when a prediction violates ``ers.outcome.prediction.v1``."""


@dataclass(frozen=True)
class Prediction:
    model_id: str
    task_id: str
    window_id: str
    status: PredictionStatus
    predicted_class: Optional[Outcome] = None
    confidence: Optional[float] = None
    abstain_reason: Optional[AbstainReason] = None
    evidence_event_ids: tuple[str, ...] = field(default_factory=tuple)

    def to_dict(self) -> dict[str, Any]:
        self.validate()
        return {
            "schema_version": PREDICTION_SCHEMA_VERSION,
            "model_id": self.model_id,
            "task_id": self.task_id,
            "window_id": self.window_id,
            "predicted_class": self.predicted_class.value if self.predicted_class else None,
            "confidence": self.confidence,
            "status": self.status.value,
            "abstain_reason": self.abstain_reason.value if self.abstain_reason else None,
            "evidence_event_ids": list(self.evidence_event_ids),
        }

    def validate(self) -> None:
        errors: list[str] = []
        if not self.model_id:
            errors.append("model_id is required")
        if not self.task_id:
            errors.append("task_id is required")
        if not self.window_id:
            errors.append("window_id is required")
        if not isinstance(self.status, PredictionStatus):
            errors.append("status must be a PredictionStatus")

        if self.status is PredictionStatus.PREDICTED:
            if self.predicted_class is None:
                errors.append("PREDICTED requires predicted_class")
            if self.confidence is None:
                errors.append("PREDICTED requires confidence")
            if self.abstain_reason is not None:
                errors.append("PREDICTED must not carry abstain_reason")
            if not self.evidence_event_ids:
                errors.append("PREDICTED requires at least one evidence event")
        elif self.status in {PredictionStatus.ABSTAINED, PredictionStatus.UNAVAILABLE}:
            if self.predicted_class is not None:
                errors.append("abstained/unavailable predictions must not assert a class")
            if self.confidence is not None:
                errors.append("abstained/unavailable predictions must not assert confidence")
            if self.abstain_reason is None:
                errors.append("abstained/unavailable predictions require abstain_reason")
        else:  # INVALID_INPUT
            if self.predicted_class is not None or self.confidence is not None:
                errors.append("INVALID_INPUT must not assert a class or confidence")

        if self.confidence is not None:
            if not isinstance(self.confidence, (int, float)) or isinstance(self.confidence, bool):
                errors.append("confidence must be a number")
            elif not math.isfinite(float(self.confidence)) or not 0.0 <= float(self.confidence) <= 1.0:
                errors.append("confidence must be finite and in [0, 1]")

        if len(self.evidence_event_ids) > 64:
            errors.append("evidence_event_ids must contain at most 64 references")
        for ref in self.evidence_event_ids:
            if not isinstance(ref, str) or not ref:
                errors.append("evidence_event_ids must be non-empty strings")

        if errors:
            raise PredictionError("; ".join(errors))
