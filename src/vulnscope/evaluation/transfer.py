"""Cross-repository pattern transfer: built from ``dev`` cases of repository A, run on ``test``
cases of *different* repositories. Same repository, same advisory and near-duplicate fixes are
excluded so a pattern is never credited for rediscovering its own source."""

from __future__ import annotations

from collections.abc import Mapping, Sequence
from dataclasses import dataclass

from vulnscope.evaluation.benchmark import BenchmarkCase
from vulnscope.evaluation.metrics import Proportion


def eligible_transfer_cases(
    source_cases: Sequence[BenchmarkCase], target_cases: Sequence[BenchmarkCase]
) -> list[BenchmarkCase]:
    """Target cases that share no repository, advisory or fix commit with any source case."""
    repos = {c.repository for c in source_cases}
    advisories = {c.advisory_id for c in source_cases}
    fixes = {c.fixed_commit for c in source_cases}
    return [
        t
        for t in sorted(target_cases, key=lambda c: c.id)
        if t.repository not in repos
        and t.advisory_id not in advisories
        and t.fixed_commit not in fixes
    ]


@dataclass(frozen=True)
class TransferResult:
    pattern_id: str
    cwe: str
    eligible: int
    detected: Proportion


def transfer_rate(
    pattern_id: str,
    cwe: str,
    source_cases: Sequence[BenchmarkCase],
    target_cases: Sequence[BenchmarkCase],
    detected_case_ids: Sequence[str],
) -> TransferResult:
    """Share of eligible same-CWE target cases the pattern's detector hit."""
    eligible = [c for c in eligible_transfer_cases(source_cases, target_cases) if c.cwe == cwe]
    hits = sum(c.id in set(detected_case_ids) for c in eligible)
    return TransferResult(pattern_id, cwe, len(eligible), Proportion(hits, len(eligible)))


def by_cwe(results: Sequence[TransferResult]) -> Mapping[str, Proportion]:
    """Pooled transfer per CWE."""
    pooled: dict[str, list[int]] = {}
    for r in results:
        entry = pooled.setdefault(r.cwe, [0, 0])
        entry[0] += r.detected.successes
        entry[1] += r.detected.total
    return {cwe: Proportion(s, t) for cwe, (s, t) in sorted(pooled.items())}
