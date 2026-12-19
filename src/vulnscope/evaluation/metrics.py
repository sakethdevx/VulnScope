"""Metric functions. Pure; zero denominators give ``None`` (undefined), never 0 or an exception.

A proportion is a :class:`Proportion` carrying its counts and a 95% Wilson interval, so a point
estimate never travels without its uncertainty.
"""

from __future__ import annotations

from collections.abc import Sequence
from dataclasses import dataclass

from vulnscope.core.stats import wilson_interval


@dataclass(frozen=True)
class Proportion:
    successes: int
    total: int

    @property
    def value(self) -> float | None:
        return self.successes / self.total if self.total else None

    @property
    def interval(self) -> tuple[float, float]:
        return wilson_interval(self.successes, self.total)


@dataclass(frozen=True)
class Confusion:
    tp: int
    fp: int
    fn: int
    tn: int

    def __post_init__(self) -> None:
        if min(self.tp, self.fp, self.fn, self.tn) < 0:
            raise ValueError("counts cannot be negative")


def precision(c: Confusion) -> Proportion:
    return Proportion(c.tp, c.tp + c.fp)


def recall(c: Confusion) -> Proportion:
    return Proportion(c.tp, c.tp + c.fn)


def false_positive_rate(c: Confusion) -> Proportion:
    return Proportion(c.fp, c.fp + c.tn)


def f1(c: Confusion) -> float | None:
    """Harmonic mean of precision and recall; ``None`` if either is undefined or both are 0."""
    p, r = precision(c).value, recall(c).value
    if p is None or r is None or p + r == 0:
        return None
    return 2 * p * r / (p + r)


@dataclass(frozen=True)
class CaseOutcome:
    """What a detector did on one benchmark case."""

    case_id: str
    flagged_vulnerable: bool  # hit the labelled location in the vulnerable version
    flagged_fixed: bool  # reported anything at the same location in the fixed version
    findings_on_fixed: int = 0
    ranks_of_hits: tuple[int, ...] = ()  # 1-based ranks of findings on the label, vulnerable side
    fixed_kloc: float = 0.0


def confusion(outcomes: Sequence[CaseOutcome]) -> Confusion:
    """Each case contributes one positive (vulnerable version) and one negative (fixed version)."""
    tp = sum(o.flagged_vulnerable for o in outcomes)
    fp = sum(o.flagged_fixed for o in outcomes)
    return Confusion(tp=tp, fp=fp, fn=len(outcomes) - tp, tn=len(outcomes) - fp)


def paired_accuracy(outcomes: Sequence[CaseOutcome]) -> Proportion:
    """Share of cases where the vulnerable version is flagged **and** the fixed one stays quiet."""
    return Proportion(
        sum(o.flagged_vulnerable and not o.flagged_fixed for o in outcomes), len(outcomes)
    )


def top_k_hit_rate(outcomes: Sequence[CaseOutcome], k: int) -> Proportion:
    if k < 1:
        raise ValueError("k must be at least 1")
    hits = sum(any(rank <= k for rank in o.ranks_of_hits) for o in outcomes)
    return Proportion(hits, len(outcomes))


def findings_per_kloc(outcomes: Sequence[CaseOutcome]) -> float | None:
    """Noise on clean (fixed) code; ``None`` when no code was measured."""
    kloc = sum(o.fixed_kloc for o in outcomes)
    return sum(o.findings_on_fixed for o in outcomes) / kloc if kloc else None


def analyst_effort(findings_reviewed: int, true_positives: int) -> float | None:
    """Findings a human must review per true positive; ``None`` with no true positive."""
    if findings_reviewed < 0 or true_positives < 0 or true_positives > findings_reviewed:
        raise ValueError("need 0 <= true_positives <= findings_reviewed")
    return findings_reviewed / true_positives if true_positives else None


@dataclass(frozen=True)
class MetricSummary:
    n_cases: int
    confusion: Confusion
    precision: Proportion
    recall: Proportion
    fpr: Proportion
    f1: float | None
    paired_accuracy: Proportion
    top_1: Proportion
    top_5: Proportion
    findings_per_kloc: float | None
    analyst_effort: float | None


def summarise(outcomes: Sequence[CaseOutcome]) -> MetricSummary:
    c = confusion(outcomes)
    reviewed = sum(len(o.ranks_of_hits) for o in outcomes) + sum(
        o.findings_on_fixed for o in outcomes
    )
    return MetricSummary(
        n_cases=len(outcomes),
        confusion=c,
        precision=precision(c),
        recall=recall(c),
        fpr=false_positive_rate(c),
        f1=f1(c),
        paired_accuracy=paired_accuracy(outcomes),
        top_1=top_k_hit_rate(outcomes, 1),
        top_5=top_k_hit_rate(outcomes, 5),
        findings_per_kloc=findings_per_kloc(outcomes),
        analyst_effort=analyst_effort(reviewed, c.tp) if reviewed >= c.tp else None,
    )
