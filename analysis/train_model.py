"""Train and export a portable read-only model artifact."""

from __future__ import annotations

import argparse
import sys
from pathlib import Path

from .dataset import DatasetError, dataset_from_files
from .model import ModelError, train_classifier


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Train and export an outcome model")
    parser.add_argument("--events", required=True, type=Path)
    parser.add_argument("--oracle", required=True, type=Path)
    parser.add_argument("--model", choices=["logreg"], default="logreg")
    parser.add_argument("--threshold", type=float, default=0.45)
    parser.add_argument("--out", required=True, type=Path)
    args = parser.parse_args(argv)
    try:
        dataset = dataset_from_files(args.events, args.oracle)
        if not dataset.examples:
            raise DatasetError("no reviewed examples were found")
        model = train_classifier(args.model, dataset.examples, threshold=args.threshold)
        args.out.parent.mkdir(parents=True, exist_ok=True)
        model.save(args.out)
    except (DatasetError, ModelError, OSError) as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 2
    print(f"model written to {args.out} ({len(dataset.examples)} reviewed examples)")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
