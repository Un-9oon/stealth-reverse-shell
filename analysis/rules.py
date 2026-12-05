"""Explicit rule and majority baselines.

Rules are intentionally conservative.  In particular they never predict
``EXECUTION_FAILED`` from missing output: absence of output is not proof
of failure.  A failure label must come from the independent oracle.
"""

from __future__ import annotations

from dataclasses import dataclass
from typing import Iterable

from .dataset import Example
from .features import TaskWindow
from .outcome import AbstainReason, Outcome, Prediction, PredictionStatus


def _flag(window: TaskWindow, name: str) -> bool:
    return any(event.get(name) is True for event in window.events)


def _count(window: TaskWindow, event_type: str) -> int:
    return sum(1 for event in window.events if event.get("event_type") == event_type)


@dataclass(frozen=True)
class RuleBaseline:
    model_id: str = "rules-v1"

    def predict(self, window: TaskWindow) -> Prediction:
        output_events = _count(window, "OUTPUT_RECEIVED")
        prompt = _flag(window, "prompt_seen") or _count(window, "PROMPT_OBSERVED") > 0
        closed = _flag(window, "socket_closed")
        evidence = window.evidence_ids

        if prompt and output_events > 0:
            return Prediction(
                model_id=self.model_id,
                task_id=window.task_id,
                window_id=window.window_id,
                status=PredictionStatus.PREDICTED,
                predicted_class=Outcome.EXECUTION_COMPLETE,
                confidence=0.75,
                evidence_event_ids=evidence,
            )

        if prompt and output_events == 0:
            # A returned prompt can legitimately follow a silent command,
            # but the evidence is weaker than output plus prompt.
            return Prediction(
                model_id=self.model_id,
                task_id=window.task_id,
                window_id=window.window_id,
                status=PredictionStatus.PREDICTED,
                predicted_class=Outcome.EXECUTION_COMPLETE,
                confidence=0.55,
                evidence_event_ids=evidence,
            )

        if output_events > 0 and closed:
            return Prediction(
                model_id=self.model_id,
                task_id=window.task_id,
                window_id=window.window_id,
                status=PredictionStatus.PREDICTED,
                predicted_class=Outcome.OUTPUT_INCOMPLETE,
                confidence=0.65,
                evidence_event_ids=evidence,
            )

        return Prediction(
            model_id=self.model_id,
            task_id=window.task_id,
            window_id=window.window_id,
            status=PredictionStatus.ABSTAINED,
            abstain_reason=AbstainReason.INSUFFICIENT_EVIDENCE,
            evidence_event_ids=evidence,
        )


@dataclass
class MajorityBaseline:
    label: Outcome = Outcome.INCONCLUSIVE
    confidence: float = 0.25
    model_id: str = "majority-v1"

    def fit(self, examples: Iterable[Example]) -> "MajorityBaseline":
        counts: dict[Outcome, int] = {}
        total = 0
        for example in examples:
            counts[example.label] = counts.get(example.label, 0) + 1
            total += 1
        if total == 0:
            raise ValueError("cannot fit majority baseline on an empty training set")
        self.label = sorted(counts, key=lambda label: (-counts[label], label.value))[0]
        self.confidence = counts[self.label] / total
        return self

    def predict(self, window: TaskWindow) -> Prediction:
        return Prediction(
            model_id=self.model_id,
            task_id=window.task_id,
            window_id=window.window_id,
            status=PredictionStatus.PREDICTED,
            predicted_class=self.label,
            confidence=self.confidence,
            evidence_event_ids=window.evidence_ids,
        )
