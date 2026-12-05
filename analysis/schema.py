"""Strict, sanitized event schema for ERS outcome analysis.

The contract deliberately mirrors ``PROJECT_SPEC.json``:

* identifiers are opaque grouping keys, never predictive features;
* command text, raw output, credentials, environment dumps, destination
  identities, scenario/fault IDs and oracle labels are forbidden;
* unknown fields are rejected rather than ignored.

Anything written by :mod:`analysis.telemetry` must pass
:func:`validate_event`.  Validation fails closed: a malformed event is a
bug in the caller, not something to silently repair.
"""

from __future__ import annotations

import re
from enum import Enum
from typing import Any, Mapping

SCHEMA_VERSION = "ers.outcome.input.v1"

# Opaque identifiers.  Keep them short, printable and free of whitespace so
# they survive JSONL round-trips without normalisation surprises.
_ID_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$")
_EVENT_ID_RE = re.compile(r"^e[0-9]{6,}$")

# Hard limits stop oversized or accidentally leaking payloads.
_MAX_ID_LEN = 64
_MAX_EVENT_BYTES = 4096
_MAX_OUTPUT_BYTES = 64 * 1024 * 1024


class SchemaError(ValueError):
    """Raised when an event violates the sanitized data contract."""


class EventType(str, Enum):
    """Observable operator-side events.

    These describe *what was seen*, not what was executed.  A
    ``COMMAND_DISPATCHED`` event means a line left the listener; it does
    not prove the endpoint ran it.
    """

    SESSION_OPEN = "SESSION_OPEN"
    SESSION_CLOSE = "SESSION_CLOSE"
    SESSION_REJECTED = "SESSION_REJECTED"
    TASK_START = "TASK_START"
    TASK_END = "TASK_END"
    COMMAND_DISPATCHED = "COMMAND_DISPATCHED"
    OUTPUT_RECEIVED = "OUTPUT_RECEIVED"
    PROMPT_OBSERVED = "PROMPT_OBSERVED"
    PING = "PING"
    PONG = "PONG"
    ERROR = "ERROR"


class ErrorClass(str, Enum):
    """Coarse error categories; never raw exception text."""

    TIMEOUT = "TIMEOUT"
    TLS = "TLS"
    PROTOCOL = "PROTOCOL"
    IO = "IO"
    AUTH = "AUTH"
    BUSY = "BUSY"
    UNKNOWN = "UNKNOWN"


class OutputSizeBucket(str, Enum):
    """Coarse output-size buckets used as model features."""

    ZERO = "0"
    TINY = "1-15"
    SMALL = "16-64"
    MEDIUM = "65-256"
    LARGE = "257-1024"
    XLARGE = "1025+"


def bucket_for(nbytes: int) -> OutputSizeBucket:
    """Map a byte count to the coarse bucket allowed by the spec."""

    if nbytes < 0:
        raise SchemaError("output_bytes must be >= 0")
    if nbytes == 0:
        return OutputSizeBucket.ZERO
    if nbytes <= 15:
        return OutputSizeBucket.TINY
    if nbytes <= 64:
        return OutputSizeBucket.SMALL
    if nbytes <= 256:
        return OutputSizeBucket.MEDIUM
    if nbytes <= 1024:
        return OutputSizeBucket.LARGE
    return OutputSizeBucket.XLARGE


# The complete, closed set of allowed keys.  ``validate_event`` rejects
# anything outside this set; the forbidden list below exists to give a
# clearer error when a caller accidentally passes sensitive data.
_FIELDS = {
    "schema_version",
    "run_id",
    "session_id",
    "task_id",
    "window_id",
    "event_id",
    "seq",
    "event_type",
    "t_rel_ms",
    "output_bytes",
    "output_size_bucket",
    "prompt_seen",
    "socket_closed",
    "output_started",
    "output_ended",
    "error_class",
}

_REQUIRED = {
    "schema_version",
    "run_id",
    "session_id",
    "event_id",
    "seq",
    "event_type",
    "t_rel_ms",
}

# Defence in depth: even if someone adds a field to ``_FIELDS`` by mistake,
# these names can never be accepted.
_FORBIDDEN = {
    "command",
    "cmd",
    "command_text",
    "output",
    "raw_output",
    "stdout",
    "stderr",
    "payload",
    "env",
    "environment",
    "password",
    "passwd",
    "secret",
    "token",
    "credential",
    "host",
    "hostname",
    "ip",
    "remote_address",
    "destination",
    "url",
    "label",
    "oracle",
    "ground_truth",
    "scenario",
    "fault",
}


def _is_bool(value: Any) -> bool:
    return isinstance(value, bool)


def _is_int(value: Any) -> bool:
    # bool is a subclass of int; reject it explicitly.
    return isinstance(value, int) and not isinstance(value, bool)


def _check_id(errors: list[str], name: str, value: Any, *, required: bool) -> None:
    if value is None:
        if required:
            errors.append(f"{name}: required identifier is null")
        return
    if not isinstance(value, str):
        errors.append(f"{name}: must be a string or null")
        return
    if len(value) > _MAX_ID_LEN or not _ID_RE.match(value):
        errors.append(f"{name}: must match {_ID_RE.pattern!r} and be <= {_MAX_ID_LEN} chars")


def validate_event(event: Mapping[str, Any]) -> list[str]:
    """Return a list of human-readable contract violations (empty = valid)."""

    errors: list[str] = []

    if not isinstance(event, Mapping):
        return ["event: must be a mapping"]

    keys = set(event)
    for key in sorted(keys & _FORBIDDEN):
        errors.append(f"{key}: forbidden field (sensitive or oracle data)")
    unknown = keys - _FIELDS - _FORBIDDEN
    for key in sorted(unknown):
        errors.append(f"{key}: unknown field (unknown fields are rejected)")
    for key in sorted(_REQUIRED - keys):
        errors.append(f"{key}: required field is missing")

    if event.get("schema_version") != SCHEMA_VERSION:
        errors.append(f"schema_version: must be {SCHEMA_VERSION!r}")

    _check_id(errors, "run_id", event.get("run_id"), required=True)
    _check_id(errors, "session_id", event.get("session_id"), required=True)
    _check_id(errors, "task_id", event.get("task_id"), required=False)
    _check_id(errors, "window_id", event.get("window_id"), required=False)

    event_id = event.get("event_id")
    if not isinstance(event_id, str) or not _EVENT_ID_RE.match(event_id):
        errors.append("event_id: must match 'e' followed by at least 6 digits")

    seq = event.get("seq")
    if not _is_int(seq) or seq < 0:
        errors.append("seq: must be a non-negative integer")

    event_type = event.get("event_type")
    if not isinstance(event_type, str) or event_type not in {e.value for e in EventType}:
        errors.append(f"event_type: must be one of {[e.value for e in EventType]}")

    t_rel_ms = event.get("t_rel_ms")
    if not _is_int(t_rel_ms) or t_rel_ms < 0:
        errors.append("t_rel_ms: must be a non-negative integer")

    output_bytes = event.get("output_bytes")
    if output_bytes is not None:
        if not _is_int(output_bytes) or output_bytes < 0:
            errors.append("output_bytes: must be a non-negative integer or null")
        elif output_bytes > _MAX_OUTPUT_BYTES:
            errors.append(f"output_bytes: must be <= {_MAX_OUTPUT_BYTES}")

    bucket = event.get("output_size_bucket")
    if bucket is not None:
        if not isinstance(bucket, str) or bucket not in {b.value for b in OutputSizeBucket}:
            errors.append(
                f"output_size_bucket: must be one of {[b.value for b in OutputSizeBucket]} or null"
            )
        elif output_bytes is not None and bucket != bucket_for(output_bytes).value:
            errors.append("output_size_bucket: does not match output_bytes")

    for name in ("prompt_seen", "socket_closed", "output_started", "output_ended"):
        value = event.get(name)
        if value is not None and not _is_bool(value):
            errors.append(f"{name}: must be a boolean or null")

    error_class = event.get("error_class")
    if error_class is not None:
        if not isinstance(error_class, str) or error_class not in {e.value for e in ErrorClass}:
            errors.append(f"error_class: must be one of {[e.value for e in ErrorClass]} or null")

    # Cheap size guard so a caller cannot smuggle a large blob through an
    # otherwise schema-valid field.
    encoded = repr(dict(event))
    if len(encoded.encode("utf-8", "replace")) > _MAX_EVENT_BYTES:
        errors.append(f"event: serialized size exceeds {_MAX_EVENT_BYTES} bytes")

    return errors


def assert_valid_event(event: Mapping[str, Any]) -> None:
    """Raise :class:`SchemaError` if ``event`` violates the contract."""

    errors = validate_event(event)
    if errors:
        raise SchemaError("; ".join(errors))


def validate_sequence(events: list[Mapping[str, Any]]) -> list[str]:
    """Validate a whole recording, including cross-event invariants.

    Checks are intentionally conservative: event IDs are unique, ``seq``
    and ``t_rel_ms`` are non-decreasing per session, and each session has
    at most one open task window.
    """

    errors: list[str] = []
    seen_event_ids: set[str] = set()
    last_seq: dict[str, int] = {}
    last_t: dict[str, int] = {}
    open_task: set[str] = set()

    for index, event in enumerate(events, start=1):
        for message in validate_event(event):
            errors.append(f"line {index}: {message}")

        event_id = event.get("event_id")
        if isinstance(event_id, str):
            if event_id in seen_event_ids:
                errors.append(f"line {index}: duplicate event_id {event_id!r}")
            seen_event_ids.add(event_id)

        session_id = event.get("session_id")
        if not isinstance(session_id, str):
            continue

        seq = event.get("seq")
        if _is_int(seq):
            previous = last_seq.get(session_id)
            if previous is not None and seq <= previous:
                errors.append(f"line {index}: seq must increase within session {session_id!r}")
            last_seq[session_id] = seq

        t_rel_ms = event.get("t_rel_ms")
        if _is_int(t_rel_ms):
            previous_t = last_t.get(session_id)
            if previous_t is not None and t_rel_ms < previous_t:
                errors.append(f"line {index}: t_rel_ms must not decrease within session")
            last_t[session_id] = t_rel_ms

        event_type = event.get("event_type")
        if event_type == EventType.TASK_START.value:
            if session_id in open_task:
                errors.append(f"line {index}: TASK_START while a task window is already open")
            open_task.add(session_id)
        elif event_type == EventType.TASK_END.value:
            if session_id not in open_task:
                errors.append(f"line {index}: TASK_END without a matching TASK_START")
            open_task.discard(session_id)
        elif event_type == EventType.SESSION_CLOSE.value:
            if session_id in open_task:
                errors.append(f"line {index}: SESSION_CLOSE while a task window is still open")
                open_task.discard(session_id)

    for session_id in sorted(open_task):
        errors.append(f"session {session_id!r}: task window left open at end of recording")

    return errors
