"""Run prediction automatically after a telemetry file becomes complete.

This is a one-way, read-only automation helper. It waits for an events JSONL
file to stop changing, validates it, loads a previously trained model artifact,
and writes predictions. It never starts a listener or executes a command.
"""

from __future__ import annotations

import argparse
import json
import sys
import time
from pathlib import Path

from .dataset import DatasetError, load_events
from .features import build_windows
from .model import ModelError, TrainedClassifier


def wait_until_stable(path: Path, *, quiet_seconds: float, timeout: float) -> None:
    if quiet_seconds <= 0 or timeout <= 0:
        raise ValueError("quiet_seconds and timeout must be positive")
    deadline = time.monotonic() + timeout
    last_size: int | None = None
    stable_since: float | None = None
    while time.monotonic() < deadline:
        if path.exists():
            size = path.stat().st_size
            now = time.monotonic()
            if size == last_size:
                if stable_since is None:
                    stable_since = now
                if now - stable_since >= quiet_seconds:
                    return
            else:
                last_size = size
                stable_since = now
        time.sleep(min(0.5, quiet_seconds / 4))
    raise TimeoutError(f"telemetry file did not become stable: {path}")


def predict_file(events_path: Path, model_path: Path, out_path: Path) -> dict[str, object]:
    events = load_events(events_path)
    windows = build_windows(events)
    model = TrainedClassifier.load(model_path)
    predictions = [model.predict(window).to_dict() for window in windows]
    report = {
        "schema_version": "ers.outcome.automated-prediction.v1",
        "evidence_status": "PREDICTIONS_REQUIRE_HUMAN_REVIEW",
        "events_path": str(events_path),
        "model": model.model_card(),
        "events": len(events),
        "task_windows": len(windows),
        "predictions": predictions,
        "limitations": [
            "Predictions are estimates and are not ground truth.",
            "A stable file means collection stopped; it does not prove task success.",
            "Review the report and compare with separately recorded labels.",
        ],
    }
    out_path.parent.mkdir(parents=True, exist_ok=True)
    out_path.write_text(json.dumps(report, indent=2, sort_keys=True) + "\n", encoding="utf-8")
    return report


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Automatically predict outcomes from a completed telemetry file")
    parser.add_argument("--events", required=True, type=Path)
    parser.add_argument("--model", required=True, type=Path, help="exported logreg model artifact")
    parser.add_argument("--out", required=True, type=Path)
    parser.add_argument("--quiet-seconds", type=float, default=3.0)
    parser.add_argument("--timeout", type=float, default=300.0)
    args = parser.parse_args(argv)
    try:
        wait_until_stable(args.events, quiet_seconds=args.quiet_seconds, timeout=args.timeout)
        report = predict_file(args.events, args.model, args.out)
    except (DatasetError, ModelError, OSError, TimeoutError, ValueError) as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 2
    print(f"prediction report written to {args.out} ({report['task_windows']} task windows)")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
