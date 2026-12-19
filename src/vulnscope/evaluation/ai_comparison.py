"""AI evaluation: compare (a) no AI, (b) AI-assisted triage, (c) AI-proposed vs human-written
patterns on the same benchmark, recording model identity and date.

Caveats are part of the output, not a footnote: public, already-fixed vulnerabilities may appear in
a model's training data (contamination), so results for pre- and post-cutoff fixes are reported
separately; and a small benchmark gives wide intervals, so "no measurable difference" is the default
reading unless the intervals separate.
"""

from __future__ import annotations

from collections.abc import Sequence
from dataclasses import dataclass
from datetime import date
from typing import Literal

from vulnscope.evaluation.metrics import CaseOutcome, MetricSummary, Proportion, summarise

CONTAMINATION_CAVEAT = (
    "Public, already-fixed vulnerabilities may be in the model's training data. Prefer fixes "
    "published after the model's training cutoff and read pre-cutoff results as an upper bound."
)
SMALL_SAMPLE_CAVEAT = "Small benchmark: read every figure with its confidence interval."


@dataclass(frozen=True)
class Condition:
    name: str
    kind: Literal["no_ai", "ai_triage", "ai_patterns", "human_patterns"]
    model: str | None  # as reported; None for the no-AI and human conditions
    run_on: date
    outcomes: Sequence[CaseOutcome]
    human_minutes: float
    fixes_after_cutoff: bool | None = None  # None: not known

    def __post_init__(self) -> None:
        if self.kind in {"ai_triage", "ai_patterns"} and not self.model:
            raise ValueError(f"condition {self.name!r} uses AI and must record the model")
        if self.human_minutes < 0:
            raise ValueError("human_minutes cannot be negative")


@dataclass(frozen=True)
class ConditionResult:
    condition: Condition
    summary: MetricSummary
    group: Literal["post_cutoff", "pre_cutoff_or_unknown", "no_ai"]


@dataclass(frozen=True)
class Comparison:
    results: tuple[ConditionResult, ...]
    caveats: tuple[str, ...]

    def distinguishable(self, a: str, b: str, metric: str = "recall") -> bool:
        """Do the 95% intervals of ``metric`` for two conditions fail to overlap?"""
        by_name = {r.condition.name: r for r in self.results}
        pa: Proportion = getattr(by_name[a].summary, metric)
        pb: Proportion = getattr(by_name[b].summary, metric)
        (la, ha), (lb, hb) = pa.interval, pb.interval
        return ha < lb or hb < la


def compare(conditions: Sequence[Condition]) -> Comparison:
    names = [c.name for c in conditions]
    if len(set(names)) != len(names):
        raise ValueError("condition names must be unique")
    results = []
    for c in conditions:
        if c.kind in {"no_ai", "human_patterns"}:
            group = "no_ai"
        else:
            group = "post_cutoff" if c.fixes_after_cutoff else "pre_cutoff_or_unknown"
        results.append(ConditionResult(c, summarise(c.outcomes), group))
    caveats = [SMALL_SAMPLE_CAVEAT]
    if any(r.group == "pre_cutoff_or_unknown" for r in results):
        caveats.insert(0, CONTAMINATION_CAVEAT)
    return Comparison(tuple(results), tuple(caveats))
