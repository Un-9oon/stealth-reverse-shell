"""End-to-end offline evaluation CLI.

Example::

    python -m analysis.evaluate \\
      --events analysis/lab/fixtures/synthetic_events.jsonl \\
      --oracle analysis/lab/oracle/synthetic_oracle.jsonl \\
      --model rules

The command never touches a listener or an implant.  It joins a frozen
recording to reviewed labels, applies a baseline or classifier, and
writes a report with coverage, risk, false-success and calibration
metrics.
"""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path
from typing import Any

from .dataset import Dataset, DatasetError, dataset_from_files
from .metrics import evaluate
from .model import ModelError, ModelUnavailable, train_classifier
from .outcome import Prediction
from .rules import MajorityBaseline, RuleBaseline
from .split import SplitError, grouped_split


def _predict(
    model_name: str,
    train,
    test,
    *,
    threshold: float,
    seed: int,
) -> tuple[list[Prediction], dict[str, Any]]:
    if model_name == "rules":
        baseline = RuleBaseline()
        return [baseline.predict(example.window) for example in test], {
            "model_id": baseline.model_id,
            "kind": "explicit-rules",
            "threshold": None,
        }

    if model_name == "majority":
        baseline = MajorityBaseline().fit(train)
        return [baseline.predict(example.window) for example in test], {
            "model_id": baseline.model_id,
            "kind": "majority-baseline",
            "label": baseline.label.value,
            "prior": round(baseline.confidence, 4),
            "threshold": None,
        }

    trained = train_classifier(model_name, train, threshold=threshold, seed=seed)
    return [trained.predict(example.window) for example in test], trained.model_card()


def run_evaluation(
    events_path: str | Path,
    oracle_path: str | Path,
    *,
    model_name: str = "rules",
    test_size: float = 0.3,
    seed: int = 42,
    threshold: float = 0.45,
) -> dict[str, Any]:
    dataset: Dataset = dataset_from_files(events_path, oracle_path)
    if not dataset.examples:
        raise DatasetError("no task windows could be joined to oracle labels")

    split = grouped_split(dataset.examples, test_size=test_size, seed=seed)
    predictions, model_card = _predict(
        model_name, split.train, split.test, threshold=threshold, seed=seed
    )
    report = evaluate(list(split.test), predictions)

    dataset_summary = dataset.summary()
    sources = set(dataset_summary["sources"])
    if sources == {"synthetic"}:
        evidence_status = "SYNTHETIC_FIXTURE_ONLY"
    elif "synthetic" in sources:
        evidence_status = "MIXED_DO_NOT_REPORT_AS_MEASURED"
    else:
        evidence_status = "LAB_DATA"

    report["evidence_status"] = evidence_status
    report["dataset"] = dataset_summary
    report["split"] = {
        "seed": seed,
        "test_size": test_size,
        "train_examples": len(split.train),
        "test_examples": len(split.test),
        "train_groups": list(split.train_groups),
        "test_groups": list(split.test_groups),
    }
    report["model"] = model_card
    report["predictions"] = [prediction.to_dict() for prediction in predictions]
    return report


def _print_summary(report: dict[str, Any]) -> None:
    print(f"evidence: {report['evidence_status']}")
    if report["evidence_status"] != "LAB_DATA":
        print("WARNING: synthetic fixtures prove the pipeline only; these are not measured results.")
    print(f"model: {report['model'].get('model_id')}")
    print(f"test examples: {report['total']}  coverage: {report['coverage']}")
    print(f"macro-F1 (covered): {report['macro_f1_covered']}  "
          f"accuracy (covered): {report['accuracy_covered']}")
    print(f"risk: {report['risk']}  false-success rate: {report['false_success_rate']}")
    print(f"status: {report['status_counts']}")
    print("per-class:")
    for name, metrics in report["per_class"].items():
        print(f"  {name:<20} precision={metrics['precision']:.3f} "
              f"recall={metrics['recall']:.3f} f1={metrics['f1']:.3f} "
              f"support={metrics['support']}")
    print("note:", report["information_limit"])


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Offline evaluation of ERS outcome predictions")
    parser.add_argument("--events", required=True, type=Path, help="events.jsonl recording")
    parser.add_argument("--oracle", required=True, type=Path, help="reviewed oracle labels")
    parser.add_argument("--model", default="rules",
                        choices=["rules", "majority", "logreg", "gbt"],
                        help="baseline or classifier (default: rules)")
    parser.add_argument("--test-size", type=float, default=0.3, help="held-out group fraction")
    parser.add_argument("--seed", type=int, default=42, help="deterministic split seed")
    parser.add_argument("--threshold", type=float, default=0.45,
                        help="abstain below this confidence (learned models)")
    parser.add_argument("--out", type=Path, default=None, help="write the full JSON report here")
    args = parser.parse_args(argv)

    try:
        report = run_evaluation(
            args.events,
            args.oracle,
            model_name=args.model,
            test_size=args.test_size,
            seed=args.seed,
            threshold=args.threshold,
        )
    except ModelUnavailable as exc:
        print(f"unavailable: {exc}", file=sys.stderr)
        return 2
    except (DatasetError, SplitError, ModelError, ValueError) as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 2

    if args.out is not None:
        args.out.parent.mkdir(parents=True, exist_ok=True)
        args.out.write_text(json.dumps(report, indent=2, sort_keys=True) + "\n", encoding="utf-8")
        print(f"report written to {args.out}")
    else:
        print(json.dumps(report, indent=2, sort_keys=True))
    _print_summary(report)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
