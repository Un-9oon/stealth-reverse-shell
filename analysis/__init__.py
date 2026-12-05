"""Read-only outcome-analysis foundation for ERS.

This package implements the *data contract* described in
``PROJECT_SPEC.json`` and ``docs/AI_HANDOVER.md``.  It contains no
execution, routing, listener-control or evasion logic: it only records
sanitized observations so that an offline classifier can later estimate
whether a predeclared laboratory task completed.

Public surface:

``analysis.schema``
    Versioned event schema, enums and strict validation.
``analysis.telemetry``
    Append-only JSONL event recorder used by the listeners.
``analysis.validate``
    Command-line validator for recorded event files.
"""

from .schema import SCHEMA_VERSION, EventType, SchemaError, validate_event
from .telemetry import EventRecorder, NullSession, SessionRecorder, TelemetryError

__all__ = [
    "SCHEMA_VERSION",
    "EventType",
    "SchemaError",
    "validate_event",
    "EventRecorder",
    "NullSession",
    "SessionRecorder",
    "TelemetryError",
]
