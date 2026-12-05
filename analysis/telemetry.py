"""Append-only, sanitized JSONL telemetry for ERS listeners.

The recorder is intentionally small and boring: one JSON object per line,
flushed after every event, with strict validation before the write.  It
never stores command text or raw output, so an event file can be shared
with the analysis pipeline without a separate redaction step.

Typical use::

    recorder = EventRecorder(run_id="lab-2026-12-05")
    session = recorder.new_session()
    session.begin_task()
    session.command_dispatched()
    session.output_received(24)
    session.prompt_observed()
    session.end_task()
    session.close()

The resulting file lives at ``telemetry/<run_id>/events.jsonl`` by
default.  ``--no-telemetry`` callers can use :class:`NullSession`, which
implements the same surface as a no-op.
"""

from __future__ import annotations

import json
import os
import re
import secrets
import threading
import time
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Callable, Optional

from .schema import (
    SCHEMA_VERSION,
    ErrorClass,
    EventType,
    SchemaError,
    assert_valid_event,
    bucket_for,
)

_PROJECT_ROOT = Path(__file__).resolve().parents[1]
_DEFAULT_OUT_DIR = _PROJECT_ROOT / "telemetry"


class TelemetryError(RuntimeError):
    """Raised when telemetry cannot be recorded safely."""


def _utc_run_id() -> str:
    stamp = datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%SZ")
    return f"run-{stamp}-{secrets.token_hex(3)}"


def _validate_id(value: str, name: str) -> str:
    if not isinstance(value, str) or not value:
        raise TelemetryError(f"{name} must be a non-empty string")
    if re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9._-]{0,63}", value) is None:
        raise TelemetryError(f"{name} must match [A-Za-z0-9._-]{{1,64}}")
    return value


class EventRecorder:
    """Owns a run directory and writes validated events to ``events.jsonl``."""

    def __init__(
        self,
        run_id: Optional[str] = None,
        out_dir: Optional[os.PathLike[str] | str] = None,
        *,
        clock: Callable[[], float] = time.monotonic,
        fsync: bool = False,
    ) -> None:
        self.run_id = _validate_id(run_id or _utc_run_id(), "run_id")
        self.out_dir = Path(out_dir) if out_dir is not None else _DEFAULT_OUT_DIR
        self.path = self.out_dir / self.run_id / "events.jsonl"
        self._clock = clock
        self._started = clock()
        self._lock = threading.Lock()
        self._fsync = fsync
        self._session_counter = 0
        self._event_counter = 0
        self._closed = False

        try:
            self.path.parent.mkdir(parents=True, exist_ok=True)
            fd = os.open(
                self.path,
                os.O_APPEND | os.O_CREAT | os.O_WRONLY,
                0o600,
            )
        except OSError as exc:  # pragma: no cover - filesystem failure
            raise TelemetryError(f"cannot open telemetry file {self.path}: {exc}") from exc
        self._fd = fd

    @property
    def elapsed_ms(self) -> int:
        return max(0, int((self._clock() - self._started) * 1000))

    def new_session(self, session_id: Optional[str] = None) -> "SessionRecorder":
        with self._lock:
            if self._closed:
                raise TelemetryError("recorder is closed")
            self._session_counter += 1
            sid = session_id or f"s{self._session_counter:04d}"
        return SessionRecorder(self, _validate_id(sid, "session_id"))

    def _next_event_id(self) -> str:
        with self._lock:
            self._event_counter += 1
            return f"e{self._event_counter:06d}"

    def _write(self, event: dict[str, Any]) -> None:
        assert_valid_event(event)
        line = json.dumps(event, sort_keys=True, separators=(",", ":"), ensure_ascii=True)
        data = (line + "\n").encode("utf-8")
        with self._lock:
            if self._closed:
                raise TelemetryError("recorder is closed")
            try:
                os.write(self._fd, data)
                if self._fsync:
                    os.fsync(self._fd)
            except OSError as exc:  # pragma: no cover - filesystem failure
                raise TelemetryError(f"cannot write telemetry event: {exc}") from exc

    def close(self) -> None:
        with self._lock:
            if self._closed:
                return
            self._closed = True
            try:
                os.close(self._fd)
            except OSError:  # pragma: no cover - already closed
                pass


class SessionRecorder:
    """Emits events for one listener session and its task windows.

    A task window is opened by :meth:`begin_task` and closed by
    :meth:`end_task`.  The listener treats each dispatched command as one
    window; a lab harness may pass explicit ``task_id`` values instead.
    """

    def __init__(self, recorder: EventRecorder, session_id: str, *, emit_open: bool = True) -> None:
        self._recorder = recorder
        self.session_id = session_id
        self._seq = 0
        self._task_counter = 0
        self._task_id: Optional[str] = None
        self._window_id: Optional[str] = None
        self._closed = False
        if emit_open:
            self.emit(EventType.SESSION_OPEN)

    # -- public API ---------------------------------------------------

    def begin_task(
        self,
        task_id: Optional[str] = None,
        window_id: Optional[str] = None,
    ) -> str:
        if self._task_id is not None:
            self.end_task()
        self._task_counter += 1
        self._task_id = _validate_id(task_id or f"t{self._task_counter:04d}", "task_id")
        self._window_id = _validate_id(window_id or self._task_id, "window_id")
        self.emit(EventType.TASK_START)
        return self._task_id

    def end_task(self, *, socket_closed: Optional[bool] = None) -> None:
        if self._task_id is None:
            return
        self.emit(EventType.TASK_END, socket_closed=socket_closed)
        self._task_id = None
        self._window_id = None

    def command_dispatched(self) -> None:
        self.emit(EventType.COMMAND_DISPATCHED)

    def output_received(self, nbytes: int) -> None:
        if nbytes < 0:
            raise TelemetryError("output size cannot be negative")
        self.emit(EventType.OUTPUT_RECEIVED, output_bytes=nbytes)

    def output_started(self) -> None:
        self.emit(EventType.OUTPUT_RECEIVED, output_started=True, output_bytes=0)

    def prompt_observed(self) -> None:
        self.emit(EventType.PROMPT_OBSERVED, prompt_seen=True)

    def ping(self) -> None:
        self.emit(EventType.PING)

    def pong(self) -> None:
        self.emit(EventType.PONG)

    def error(self, error_class: ErrorClass = ErrorClass.UNKNOWN) -> None:
        self.emit(EventType.ERROR, error_class=error_class.value)

    def reject(self, reason: str) -> None:
        # Reason is a coarse enum, never free text from a peer.
        if reason not in {"busy", "unauthorized"}:
            reason = "busy"
        self.emit(EventType.SESSION_REJECTED, error_class=(
            ErrorClass.BUSY.value if reason == "busy" else ErrorClass.AUTH.value
        ))

    def close(self) -> None:
        if self._closed:
            return
        self.end_task(socket_closed=True)
        self.emit(EventType.SESSION_CLOSE, socket_closed=True)
        self._closed = True

    # -- internals ----------------------------------------------------

    def emit(self, event_type: EventType, **fields: Any) -> dict[str, Any]:
        if self._closed and event_type is not EventType.SESSION_CLOSE:
            raise TelemetryError("session is closed")
        self._seq += 1
        event: dict[str, Any] = {
            "schema_version": SCHEMA_VERSION,
            "run_id": self._recorder.run_id,
            "session_id": self.session_id,
            "task_id": self._task_id,
            "window_id": self._window_id,
            "event_id": self._recorder._next_event_id(),
            "seq": self._seq,
            "event_type": event_type.value,
            "t_rel_ms": self._recorder.elapsed_ms,
            "output_bytes": None,
            "output_size_bucket": None,
            "prompt_seen": None,
            "socket_closed": None,
            "output_started": None,
            "output_ended": None,
            "error_class": None,
        }
        for key, value in fields.items():
            if key not in event:
                raise TelemetryError(f"unknown telemetry field: {key}")
            event[key] = value
        if event.get("output_bytes") is not None:
            event["output_size_bucket"] = bucket_for(event["output_bytes"]).value
        if event.get("output_started") is True:
            event["output_started"] = True
        try:
            self._recorder._write(event)
        except SchemaError as exc:
            raise TelemetryError(f"internal telemetry contract violation: {exc}") from exc
        return event


class NullSession:
    """No-op session used when telemetry is explicitly disabled.

    It mirrors the subset of :class:`SessionRecorder` the listeners need,
    so the hot path does not need ``if recorder is not None`` checks.
    """

    session_id = "disabled"
    task_id = None

    def begin_task(self, task_id: Optional[str] = None, window_id: Optional[str] = None) -> str:
        return task_id or "disabled"

    def end_task(self, *, socket_closed: Optional[bool] = None) -> None:
        return None

    def command_dispatched(self) -> None:
        return None

    def output_received(self, nbytes: int) -> None:
        return None

    def output_started(self) -> None:
        return None

    def prompt_observed(self) -> None:
        return None

    def ping(self) -> None:
        return None

    def pong(self) -> None:
        return None

    def error(self, error_class: ErrorClass = ErrorClass.UNKNOWN) -> None:
        return None

    def reject(self, reason: str) -> None:
        return None

    def close(self) -> None:
        return None
