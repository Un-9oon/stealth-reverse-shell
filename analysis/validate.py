"""Command-line validator for ERS telemetry recordings.

Usage::

    python3 -m analysis.validate telemetry/run-.../events.jsonl
    python3 -m analysis.validate --json path/to/events.jsonl

Exit codes: ``0`` valid, ``1`` contract violations, ``2`` I/O or parse
failure.  The validator is read-only and never rewrites the input.
"""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path
from typing import Any

from .schema import validate_sequence


def _load(path: Path) -> tuple[list[dict[str, Any]], list[str]]:
    events: list[dict[str, Any]] = []
    errors: list[str] = []
    try:
        with path.open("r", encoding="utf-8") as handle:
            for lineno, line in enumerate(handle, start=1):
                line = line.strip()
                if not line:
                    continue
                try:
                    value = json.loads(line)
                except json.JSONDecodeError as exc:
                    errors.append(f"line {lineno}: invalid JSON: {exc.msg}")
                    continue
                if not isinstance(value, dict):
                    errors.append(f"line {lineno}: event must be a JSON object")
                    continue
                events.append(value)
    except OSError as exc:
        raise SystemExit(f"error: cannot read {path}: {exc}") from exc
    return events, errors


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Validate an ERS events.jsonl recording")
    parser.add_argument("path", type=Path, help="path to events.jsonl")
    parser.add_argument("--json", action="store_true", help="emit a machine-readable summary")
    args = parser.parse_args(argv)

    events, errors = _load(args.path)
    errors.extend(validate_sequence(events))

    sessions = {e.get("session_id") for e in events if isinstance(e.get("session_id"), str)}
    tasks = {
        (e.get("run_id"), e.get("session_id"), e.get("task_id"))
        for e in events
        if isinstance(e.get("task_id"), str) and e.get("event_type") == "TASK_START"
    }
    summary = {
        "path": str(args.path),
        "events": len(events),
        "sessions": len(sessions),
        "tasks": len(tasks),
        "valid": not errors,
        "errors": errors,
    }

    if args.json:
        json.dump(summary, sys.stdout, indent=2, sort_keys=True)
        sys.stdout.write("\n")
    else:
        status = "OK" if summary["valid"] else "INVALID"
        print(f"{status}: {summary['events']} events, {summary['sessions']} sessions, "
              f"{summary['tasks']} tasks")
        for message in errors[:50]:
            print(f"  - {message}")
        if len(errors) > 50:
            print(f"  ... and {len(errors) - 50} more")

    return 0 if summary["valid"] else 1


if __name__ == "__main__":
    raise SystemExit(main())
