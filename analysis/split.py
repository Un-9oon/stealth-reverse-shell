"""Leakage-resistant splits.

Every example from the same machine/period/session group must land on one
side of a split.  Splitting individual task windows at random would let a
model memorise session-specific artefacts and inflate results.
"""

from __future__ import annotations

import random
from dataclasses import dataclass
from typing import Iterable

from .dataset import Example


class SplitError(ValueError):
    """Raised when a grouped split cannot be produced safely."""


@dataclass(frozen=True)
class Split:
    train: tuple[Example, ...]
    test: tuple[Example, ...]
    train_groups: tuple[str, ...]
    test_groups: tuple[str, ...]
    seed: int

    def assert_disjoint(self) -> None:
        overlap = set(self.train_groups) & set(self.test_groups)
        if overlap:
            raise SplitError(f"group leakage between train and test: {sorted(overlap)}")


def grouped_split(
    examples: Iterable[Example],
    *,
    test_size: float = 0.3,
    seed: int = 42,
) -> Split:
    examples = list(examples)
    if not 0.0 < test_size < 1.0:
        raise SplitError("test_size must be in (0, 1)")

    groups = sorted({example.group_id for example in examples})
    if len(groups) < 2:
        raise SplitError("at least two groups are required for a held-out split")

    rng = random.Random(seed)
    rng.shuffle(groups)
    n_test = max(1, min(len(groups) - 1, round(len(groups) * test_size)))
    test_groups = tuple(sorted(groups[:n_test]))
    train_groups = tuple(sorted(groups[n_test:]))

    train = tuple(e for e in examples if e.group_id in set(train_groups))
    test = tuple(e for e in examples if e.group_id in set(test_groups))
    split = Split(train, test, train_groups, test_groups, seed)
    split.assert_disjoint()
    return split


def leave_one_group_out(
    examples: Iterable[Example],
) -> list[tuple[tuple[Example, ...], tuple[Example, ...], str]]:
    examples = list(examples)
    groups = sorted({example.group_id for example in examples})
    folds: list[tuple[tuple[Example, ...], tuple[Example, ...], str]] = []
    for group in groups:
        train = tuple(e for e in examples if e.group_id != group)
        test = tuple(e for e in examples if e.group_id == group)
        if train and test:
            folds.append((train, test, group))
    return folds
