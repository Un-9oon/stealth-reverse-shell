"""Offline comparison of reviewed lab test windows and defensive alerts.

Inputs are normalized JSONL records. This module never reads raw endpoint
logs, starts tests, or interacts with a listener. Keep raw log collection and
redaction in the lab's approved tooling; only export the fields below.
"""

from __future__ import annotations

import argparse
import json
import sys
from collections import Counter
from pathlib import Path
from typing import Any

WINDOW_FIELDS = {"run_id", "case_id", "start_ms", "end_ms", "expected_alert", "category", "reviewed"}
ALERT_FIELDS = {"run_id", "alert_id", "observed_ms", "category", "source"}
SAFE_CATEGORIES = {"PROCESS_ACTIVITY", "NETWORK_ACTIVITY", "POLICY_ALERT", "SECURITY_EVENT", "OTHER"}


class ComparisonError(ValueError):
    """Raised when normalized inputs do not meet the comparison contract."""


def _read_jsonl(path: Path, fields: set[str], kind: str) -> list[dict[str, Any]]:
    rows: list[dict[str, Any]] = []
    try:
        with path.open("r", encoding="utf-8") as handle:
            for line_no, line in enumerate(handle, 1):
                if not line.strip():
                    continue
                try:
                    row = json.loads(line)
                except json.JSONDecodeError as exc:
                    raise ComparisonError(f"{path}:{line_no}: invalid JSON: {exc.msg}") from exc
                if not isinstance(row, dict):
                    raise ComparisonError(f"{path}:{line_no}: expected a JSON object")
                extra = set(row) - fields
                missing = fields - set(row)
                if extra or missing:
                    raise ComparisonError(
                        f"{path}:{line_no}: unexpected fields={sorted(extra)}, missing fields={sorted(missing)}"
                    )
                rows.append(row)
    except OSError as exc:
        raise ComparisonError(f"cannot read {path}: {exc}") from exc
    return rows


def _valid_id(value: Any) -> bool:
    return isinstance(value, str) and 1 <= len(value) <= 64 and value.isascii() and all(
        ch.isalnum() or ch in "._-" for ch in value
    )


def _validate(windows: list[dict[str, Any]], alerts: list[dict[str, Any]]) -> None:
    seen_cases: set[tuple[str, str]] = set()
    seen_alerts: set[tuple[str, str]] = set()
    by_run_category: dict[tuple[str, str], list[tuple[int, int, str]]] = {}
    for i, row in enumerate(windows, 1):
        if not _valid_id(row["run_id"]) or not _valid_id(row["case_id"]):
            raise ComparisonError(f"test window {i}: run_id and case_id must be opaque IDs")
        key = (row["run_id"], row["case_id"])
        if key in seen_cases:
            raise ComparisonError(f"duplicate test window: {key}")
        seen_cases.add(key)
        if (isinstance(row["start_ms"], bool) or not isinstance(row["start_ms"], int)
                or isinstance(row["end_ms"], bool) or not isinstance(row["end_ms"], int)
                or row["start_ms"] < 0 or row["end_ms"] < row["start_ms"]):
            raise ComparisonError(f"test window {i}: invalid relative time bounds")
        if not isinstance(row["expected_alert"], bool) or not isinstance(row["reviewed"], bool):
            raise ComparisonError(f"test window {i}: expected_alert and reviewed must be booleans")
        if row["reviewed"] is not True:
            raise ComparisonError(f"test window {i}: labels must be reviewed before evaluation")
        if not isinstance(row["category"], str) or row["category"] not in SAFE_CATEGORIES:
            raise ComparisonError(f"test window {i}: unsupported category")
        group = (row["run_id"], row["category"])
        by_run_category.setdefault(group, []).append((row["start_ms"], row["end_ms"], row["case_id"]))

    for group, intervals in by_run_category.items():
        intervals.sort()
        for previous, current in zip(intervals, intervals[1:]):
            if current[0] <= previous[1]:
                raise ComparisonError(
                    f"overlapping windows for run/category {group}: {previous[2]} and {current[2]}"
                )

    for i, row in enumerate(alerts, 1):
        if not _valid_id(row["run_id"]) or not _valid_id(row["alert_id"]) or not _valid_id(row["source"]):
            raise ComparisonError(f"alert {i}: run_id, alert_id, and source must be opaque IDs")
        key = (row["run_id"], row["alert_id"])
        if key in seen_alerts:
            raise ComparisonError(f"duplicate alert: {key}")
        seen_alerts.add(key)
        if isinstance(row["observed_ms"], bool) or not isinstance(row["observed_ms"], int) or row["observed_ms"] < 0:
            raise ComparisonError(f"alert {i}: observed_ms must be a non-negative relative time")
        if not isinstance(row["category"], str) or row["category"] not in SAFE_CATEGORIES:
            raise ComparisonError(f"alert {i}: unsupported category")


def compare(windows: list[dict[str, Any]], alerts: list[dict[str, Any]]) -> dict[str, Any]:
    """Match same-category alerts occurring in reviewed test windows.

    Alerts may match at most one window. Unmatched alerts are counted as
    false alarms; expected-alert windows without a match are misses.
    """
    _validate(windows, alerts)
    ordered_alerts = sorted(alerts, key=lambda a: (a["run_id"], a["observed_ms"], a["alert_id"]))
    used_alert_ids: set[tuple[str, str]] = set()
    rows: list[dict[str, Any]] = []
    latencies: list[int] = []
    counts: Counter[str] = Counter()

    for window in sorted(windows, key=lambda w: (w["run_id"], w["start_ms"], w["case_id"])):
        candidates = [a for a in ordered_alerts
                      if a["run_id"] == window["run_id"]
                      and a["category"] == window["category"]
                      and window["start_ms"] <= a["observed_ms"] <= window["end_ms"]
                      and (a["run_id"], a["alert_id"]) not in used_alert_ids]
        match = candidates[0] if candidates else None
        if match:
            used_alert_ids.add((match["run_id"], match["alert_id"]))
        if window["expected_alert"]:
            outcome = "DETECTED" if match else "MISSED"
        else:
            outcome = "FALSE_ALARM" if match else "NO_ALERT_EXPECTED"
        counts[outcome] += 1
        latency = match["observed_ms"] - window["start_ms"] if match else None
        if window["expected_alert"] and latency is not None:
            latencies.append(latency)
        rows.append({"run_id": window["run_id"], "case_id": window["case_id"],
                     "category": window["category"], "outcome": outcome,
                     "matched_alert_id": match["alert_id"] if match else None,
                     "alert_source": match["source"] if match else None,
                     "alert_latency_ms": latency})

    unmatched = [a for a in ordered_alerts if (a["run_id"], a["alert_id"]) not in used_alert_ids]
    # Any alert outside a reviewed window is also surfaced as a false alarm candidate.
    extra_alerts = [{"run_id": a["run_id"], "alert_id": a["alert_id"],
                     "source": a["source"], "category": a["category"],
                     "outcome": "UNMATCHED_ALERT"} for a in unmatched]
    detected = counts["DETECTED"]
    expected = detected + counts["MISSED"]
    benign = counts["FALSE_ALARM"] + counts["NO_ALERT_EXPECTED"]
    false_alarm_windows = counts["FALSE_ALARM"]
    return {
        "schema_version": "ers.defensive-comparison.report.v1",
        "evidence_status": "REVIEWED_LAB_INPUTS_REQUIRED",
        "summary": {
            "test_windows": len(windows), "alerts": len(alerts),
            "detected": detected, "missed": counts["MISSED"],
            "false_alarm_windows": false_alarm_windows,
            "no_alert_expected": counts["NO_ALERT_EXPECTED"],
            "unmatched_alerts": len(unmatched),
            "detection_rate": round(detected / expected, 4) if expected else None,
            "miss_rate": round(counts["MISSED"] / expected, 4) if expected else None,
            "false_positive_rate": round(false_alarm_windows / benign, 4) if benign else None,
            "mean_alert_latency_ms": round(sum(latencies) / len(latencies), 2) if latencies else None,
        },
        "window_results": rows,
        "unmatched_alerts": extra_alerts,
        "limitations": [
            "Matching uses exact run ID, category, and relative-time-window overlap; it does not prove causation.",
            "Unmatched alerts are candidates for analyst review, not automatically confirmed false positives.",
            "Results are only as reliable as the reviewed labels, clock alignment, and sanitized alert export.",
        ],
    }


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Compare reviewed lab windows with normalized defender alerts")
    parser.add_argument("--windows", required=True, type=Path, help="reviewed test-window JSONL")
    parser.add_argument("--alerts", required=True, type=Path, help="sanitized defender-alert JSONL")
    parser.add_argument("--out", type=Path, help="write report JSON to this path (default: stdout)")
    args = parser.parse_args(argv)
    try:
        windows = _read_jsonl(args.windows, WINDOW_FIELDS, "test window")
        alerts = _read_jsonl(args.alerts, ALERT_FIELDS, "alert")
        report = compare(windows, alerts)
    except ComparisonError as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 2
    rendered = json.dumps(report, indent=2, sort_keys=True) + "\n"
    if args.out:
        args.out.write_text(rendered, encoding="utf-8")
    else:
        sys.stdout.write(rendered)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
