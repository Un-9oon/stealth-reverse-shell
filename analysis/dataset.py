"""Dataset assembly: sanitized events + separately recorded oracle labels.

The oracle file is the only place ground truth lives.  It is loaded after
feature extraction and is never merged into the event stream, so a model
cannot accidentally read a label as a feature.
"""

from __future__ import annotations

import json
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Iterable, Mapping

from .features import TaskWindow, build_windows, extract_features
from .outcome import Outcome
from .schema import validate_sequence

_ORACLE_FIELDS = {
    "run_id",
    "session_id",
    "task_id",
    "label",
    "machine_id",
    "os",
    "collection_period",
    "source",
    "harmless_task",
    "notes",
}


class DatasetError(ValueError):
    """Raised when events and oracle records cannot be joined safely."""


def read_jsonl(path: str | Path) -> list[dict[str, Any]]:
    records: list[dict[str, Any]] = []
    with Path(path).open("r", encoding="utf-8") as handle:
        for lineno, line in enumerate(handle, start=1):
            line = line.strip()
            if not line:
                continue
            try:
                value = json.loads(line)
            except json.JSONDecodeError as exc:
                raise DatasetError(f"{path}:{lineno}: invalid JSON: {exc.msg}") from exc
            if not isinstance(value, dict):
                raise DatasetError(f"{path}:{lineno}: expected a JSON object")
            records.append(value)
    return records


def task_key(run_id: str, session_id: str, task_id: str) -> str:
    return f"{run_id}/{session_id}/{task_id}"


@dataclass(frozen=True)
class OracleRecord:
    run_id: str
    session_id: str
    task_id: str
    label: Outcome
    machine_id: str
    os: str
    collection_period: str
    source: str
    harmless_task: bool
    notes: str = ""

    @property
    def key(self) -> str:
        return task_key(self.run_id, self.session_id, self.task_id)

    @property
    def group_id(self) -> str:
        # Grouping for splits: never put the same machine, period and
        # session on both sides of a train/test boundary.
        return f"{self.machine_id}|{self.collection_period}|{self.session_id}"


def load_oracle(path: str | Path) -> list[OracleRecord]:
    records: list[OracleRecord] = []
    seen: set[str] = set()
    for index, raw in enumerate(read_jsonl(path), start=1):
        unknown = set(raw) - _ORACLE_FIELDS
        if unknown:
            raise DatasetError(f"oracle line {index}: unknown fields {sorted(unknown)}")
        missing = {"run_id", "session_id", "task_id", "label", "machine_id", "os",
                   "collection_period", "source", "harmless_task"} - set(raw)
        if missing:
            raise DatasetError(f"oracle line {index}: missing fields {sorted(missing)}")
        try:
            label = Outcome(str(raw["label"]))
        except ValueError as exc:
            raise DatasetError(f"oracle line {index}: unknown label {raw['label']!r}") from exc
        if raw["source"] not in {"synthetic", "lab"}:
            raise DatasetError(f"oracle line {index}: source must be 'synthetic' or 'lab'")
        if raw["harmless_task"] is not True:
            raise DatasetError(
                f"oracle line {index}: only predeclared harmless tasks are supported"
            )
        record = OracleRecord(
            run_id=str(raw["run_id"]),
            session_id=str(raw["session_id"]),
            task_id=str(raw["task_id"]),
            label=label,
            machine_id=str(raw["machine_id"]),
            os=str(raw["os"]),
            collection_period=str(raw["collection_period"]),
            source=str(raw["source"]),
            harmless_task=True,
            notes=str(raw.get("notes", "")),
        )
        if record.key in seen:
            raise DatasetError(f"oracle line {index}: duplicate task key {record.key!r}")
        seen.add(record.key)
        records.append(record)
    return records


@dataclass(frozen=True)
class Example:
    window: TaskWindow
    features: dict[str, float]
    label: Outcome
    group_id: str
    machine_id: str
    os: str
    collection_period: str
    source: str = "lab"


@dataclass
class Dataset:
    examples: list[Example] = field(default_factory=list)
    windows_without_oracle: list[str] = field(default_factory=list)
    oracle_without_window: list[str] = field(default_factory=list)

    def summary(self) -> dict[str, Any]:
        labels: dict[str, int] = {}
        sources: dict[str, int] = {}
        for example in self.examples:
            labels[example.label.value] = labels.get(example.label.value, 0) + 1
            sources[example.source] = sources.get(example.source, 0) + 1
        return {
            "examples": len(self.examples),
            "groups": len({e.group_id for e in self.examples}),
            "machines": len({e.machine_id for e in self.examples}),
            "sessions": len({(e.machine_id, e.window.session_id) for e in self.examples}),
            "labels": dict(sorted(labels.items())),
            "sources": dict(sorted(sources.items())),
            "windows_without_oracle": list(self.windows_without_oracle),
            "oracle_without_window": list(self.oracle_without_window),
        }


def load_events(path: str | Path) -> list[dict[str, Any]]:
    events = read_jsonl(path)
    errors = validate_sequence(events)
    if errors:
        raise DatasetError("; ".join(errors[:10]))
    return events


def build_dataset(
    events: Iterable[Mapping[str, Any]],
    oracle: Iterable[OracleRecord],
) -> Dataset:
    windows = build_windows(events)
    by_key = {record.key: record for record in oracle}
    dataset = Dataset(
        oracle_without_window=sorted(set(by_key) - {w.key for w in windows}),
    )

    for window in windows:
        record = by_key.get(window.key)
        if record is None:
            dataset.windows_without_oracle.append(window.key)
            continue
        dataset.examples.append(
            Example(
                window=window,
                features=extract_features(window),
                label=record.label,
                group_id=record.group_id,
                machine_id=record.machine_id,
                os=record.os,
                collection_period=record.collection_period,
                source=record.source,
            )
        )
    return dataset


def dataset_from_files(events_path: str | Path, oracle_path: str | Path) -> Dataset:
    return build_dataset(load_events(events_path), load_oracle(oracle_path))


def label_counts(examples: Iterable[Example]) -> dict[str, int]:
    counts: dict[str, int] = {}
    for example in examples:
        counts[example.label.value] = counts.get(example.label.value, 0) + 1
    return dict(sorted(counts.items()))


def group_ids(examples: Iterable[Example]) -> list[str]:
    return sorted({example.group_id for example in examples})
