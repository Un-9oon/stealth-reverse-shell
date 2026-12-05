"""Task-window construction and hand-designed features.

Features use only allowed observations: event order, timing, coarse
output-size buckets and completeness flags.  Command text, raw output and
destination identities never appear here.  IDs are used for grouping and
evidence references only, never as model inputs.
"""

from __future__ import annotations

from dataclasses import dataclass
from typing import Any, Iterable, Mapping

from .schema import ErrorClass, OutputSizeBucket, validate_event

# Base features, in a fixed order so models and reports stay comparable.
_BASE_FEATURES = (
    "event_count",
    "duration_ms",
    "output_events",
    "output_bytes_total",
    "output_bytes_max",
    "prompt_events",
    "ping_events",
    "pong_events",
    "error_events",
    "distinct_event_types",
    "output_started",
    "output_ended",
    "socket_closed",
    "prompt_seen",
)

_BUCKET_FEATURES = {
    OutputSizeBucket.ZERO.value: "bucket_0",
    OutputSizeBucket.TINY.value: "bucket_1_15",
    OutputSizeBucket.SMALL.value: "bucket_16_64",
    OutputSizeBucket.MEDIUM.value: "bucket_65_256",
    OutputSizeBucket.LARGE.value: "bucket_257_1024",
    OutputSizeBucket.XLARGE.value: "bucket_1025_plus",
}

_ERROR_FEATURES = {
    ErrorClass.TIMEOUT.value: "error_timeout",
    ErrorClass.TLS.value: "error_tls",
    ErrorClass.PROTOCOL.value: "error_protocol",
    ErrorClass.IO.value: "error_io",
    ErrorClass.AUTH.value: "error_auth",
    ErrorClass.BUSY.value: "error_busy",
    ErrorClass.UNKNOWN.value: "error_unknown",
}

FEATURE_NAMES: tuple[str, ...] = (
    _BASE_FEATURES
    + tuple(_BUCKET_FEATURES.values())
    + tuple(_ERROR_FEATURES.values())
)


class FeatureError(ValueError):
    """Raised when events cannot be turned into a valid task window."""


@dataclass(frozen=True)
class TaskWindow:
    run_id: str
    session_id: str
    task_id: str
    window_id: str
    events: tuple[dict[str, Any], ...]
    start_ms: int
    end_ms: int

    @property
    def key(self) -> str:
        return f"{self.run_id}/{self.session_id}/{self.task_id}"

    @property
    def evidence_ids(self) -> tuple[str, ...]:
        return tuple(
            str(event["event_id"])
            for event in self.events
            if isinstance(event.get("event_id"), str)
        )

    @property
    def duration_ms(self) -> int:
        return self.end_ms - self.start_ms


def build_windows(events: Iterable[Mapping[str, Any]]) -> list[TaskWindow]:
    """Group validated events into task windows.

    Session-level events (``task_id`` null) are intentionally excluded:
    they describe the transport, not a predeclared task episode.  A lab
    harness that needs a wider context should emit task-scoped events.
    """

    groups: dict[tuple[str, str, str], list[dict[str, Any]]] = {}
    for index, raw in enumerate(events, start=1):
        event = dict(raw)
        errors = validate_event(event)
        if errors:
            raise FeatureError(f"event {index}: {'; '.join(errors)}")

        task_id = event.get("task_id")
        if task_id is None:
            continue
        if not isinstance(task_id, str):
            raise FeatureError(f"event {index}: task_id must be a string or null")
        key = (event["run_id"], event["session_id"], task_id)
        groups.setdefault(key, []).append(event)

    windows: list[TaskWindow] = []
    for (run_id, session_id, task_id), group in groups.items():
        group.sort(key=lambda e: (e.get("t_rel_ms", 0), e.get("seq", 0)))
        window_ids = {e.get("window_id") for e in group if e.get("window_id")}
        if len(window_ids) > 1:
            raise FeatureError(f"task {task_id!r} spans multiple window_ids: {sorted(window_ids)}")
        window_id = next(iter(window_ids), task_id)
        times = [int(e.get("t_rel_ms", 0)) for e in group]
        windows.append(
            TaskWindow(
                run_id=run_id,
                session_id=session_id,
                task_id=task_id,
                window_id=str(window_id),
                events=tuple(group),
                start_ms=min(times),
                end_ms=max(times),
            )
        )

    windows.sort(key=lambda w: (w.run_id, w.session_id, w.start_ms, w.task_id))
    return windows


def _as_int(value: Any) -> int:
    if isinstance(value, bool) or not isinstance(value, int):
        return 0
    return value


def extract_features(window: TaskWindow) -> dict[str, float]:
    """Return the fixed feature vector for one task window."""

    events = window.events
    output_events = [e for e in events if e.get("event_type") == "OUTPUT_RECEIVED"]
    output_sizes = [_as_int(e.get("output_bytes")) for e in output_events]
    outputs_total = sum(output_sizes)
    outputs_max = max(output_sizes, default=0)

    features: dict[str, float] = {
        "event_count": float(len(events)),
        "duration_ms": float(window.duration_ms),
        "output_events": float(len(output_events)),
        "output_bytes_total": float(outputs_total),
        "output_bytes_max": float(outputs_max),
        "prompt_events": float(
            sum(1 for e in events if e.get("event_type") == "PROMPT_OBSERVED" or e.get("prompt_seen") is True)
        ),
        "ping_events": float(sum(1 for e in events if e.get("event_type") == "PING")),
        "pong_events": float(sum(1 for e in events if e.get("event_type") == "PONG")),
        "error_events": float(sum(1 for e in events if e.get("event_type") == "ERROR")),
        "distinct_event_types": float(len({e.get("event_type") for e in events})),
        "output_started": float(
            any(e.get("output_started") is True for e in events) or bool(output_events)
        ),
        "output_ended": float(
            any(e.get("output_ended") is True for e in events)
            or any(e.get("event_type") == "PROMPT_OBSERVED" for e in events)
        ),
        "socket_closed": float(any(e.get("socket_closed") is True for e in events)),
        "prompt_seen": float(any(e.get("prompt_seen") is True for e in events)),
    }

    for feature in _BUCKET_FEATURES.values():
        features[feature] = 0.0
    for event in output_events:
        bucket = event.get("output_size_bucket")
        if isinstance(bucket, str) and bucket in _BUCKET_FEATURES:
            features[_BUCKET_FEATURES[bucket]] += 1.0

    for feature in _ERROR_FEATURES.values():
        features[feature] = 0.0
    for event in events:
        error_class = event.get("error_class")
        if isinstance(error_class, str) and error_class in _ERROR_FEATURES:
            features[_ERROR_FEATURES[error_class]] += 1.0

    missing = set(FEATURE_NAMES) - set(features)
    if missing:
        raise FeatureError(f"internal feature mismatch: missing {sorted(missing)}")
    return features


def feature_vector(window: TaskWindow) -> list[float]:
    features = extract_features(window)
    return [features[name] for name in FEATURE_NAMES]
