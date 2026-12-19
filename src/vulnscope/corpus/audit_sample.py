"""Audit sampling and label-error estimation (Phase 3 exit: a measured label-error rate)."""

from __future__ import annotations

import hashlib
from collections.abc import Sequence
from dataclasses import dataclass

from vulnscope.core.stats import wilson_interval
from vulnscope.corpus.pair import CorpusPair


def audit_sample(
    pairs: Sequence[CorpusPair], *, fraction_percent: int = 20, salt: str = "vulnscope-audit-v1"
) -> list[CorpusPair]:
    """A deterministic sample of about ``fraction_percent`` of ``pairs`` (at least 1 if any).

    Pairs are ranked by a salted hash of their id, so adding pairs never reshuffles earlier picks
    more than necessary and the same corpus always yields the same sample.
    """
    if not 0 < fraction_percent <= 100:
        raise ValueError("fraction_percent must be in 1..100")
    if not pairs:
        return []
    count = max(1, -(-len(pairs) * fraction_percent // 100))
    ranked = sorted(pairs, key=lambda p: hashlib.sha256(f"{salt}|{p.id}".encode()).hexdigest())
    return sorted(ranked[:count], key=lambda p: p.id)


@dataclass(frozen=True)
class LabelErrorEstimate:
    audited: int
    wrong: int
    rate: float | None
    low: float
    high: float


def estimate_label_error(audited: int, wrong: int) -> LabelErrorEstimate:
    """Observed label-error rate with a 95% Wilson interval; ``rate`` is None with no audits."""
    low, high = wilson_interval(wrong, audited)
    return LabelErrorEstimate(audited, wrong, wrong / audited if audited else None, low, high)
