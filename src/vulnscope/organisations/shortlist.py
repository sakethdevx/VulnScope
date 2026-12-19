"""Shortlist builder: a *reading list* with explanations, never a target list.

Gates (rubric, "Shortlisting"): the record is verified and not stale; no un-overridden blockers;
Dimension C raw >= ``c_threshold`` (default 50) and C coverage >= ``c_coverage`` (default 80)
compared as integer points. Order: researcher-chosen weights over the raw points of A, B and D,
stored with the run (default: A raw + B raw). Nothing here selects, authorises, scans or contacts.
"""

from __future__ import annotations

from collections.abc import Mapping, Sequence
from dataclasses import dataclass
from datetime import date
from fractions import Fraction

from vulnscope.organisations.models import OrganisationRecord
from vulnscope.organisations.scoring import RUBRIC_VERSION, ScoreResult, score

DEFAULT_WEIGHTS: Mapping[str, int] = {"A": 1, "B": 1, "D": 0}
DEFAULT_C_THRESHOLD = 50
DEFAULT_C_COVERAGE = 80


@dataclass(frozen=True)
class ShortlistEntry:
    organisation_id: str
    weighted_score: Fraction
    result: ScoreResult
    explanation: tuple[str, ...]


@dataclass(frozen=True)
class Exclusion:
    organisation_id: str
    reasons: tuple[str, ...]


@dataclass(frozen=True)
class ShortlistRun:
    """A reproducible record of one run: inputs are stored with the output."""

    rubric_version: str
    evaluated_on: date
    weights: Mapping[str, int]
    c_threshold: int
    c_coverage: int
    supported_ecosystems: tuple[str, ...]
    entries: tuple[ShortlistEntry, ...]
    excluded: tuple[Exclusion, ...]


def _explain(result: ScoreResult) -> tuple[str, ...]:
    lines: list[str] = []
    for dim in result.dimensions.values():
        lines.append(
            f"{dim.name}: raw {dim.raw}, assessed {dim.assessed_max}/100, "
            f"range {dim.floor}-{dim.ceiling}"
        )
        for c in dim.criteria:
            if c.outcome == "earned":
                cite = f" '{c.quote}' [{c.source_url}]" if c.quote and c.source_url else ""
                lines.append(f"  {c.id} +{c.points}: {c.explanation}{cite}")
            else:
                lines.append(f"  {c.id} {c.outcome}: {c.explanation}")
    return tuple(lines)


def build_shortlist(
    records: Sequence[OrganisationRecord],
    today: date,
    *,
    weights: Mapping[str, int] | None = None,
    c_threshold: int = DEFAULT_C_THRESHOLD,
    c_coverage: int = DEFAULT_C_COVERAGE,
    supported_ecosystems: Sequence[str] = (),
) -> ShortlistRun:
    chosen = dict(DEFAULT_WEIGHTS if weights is None else weights)
    if set(chosen) - {"A", "B", "D"} or any(w < 0 for w in chosen.values()):
        raise ValueError("weights must be non-negative and only cover dimensions A, B and D")
    entries: list[ShortlistEntry] = []
    excluded: list[Exclusion] = []
    for record in records:
        result = score(record, today, supported_ecosystems)
        reasons: list[str] = list(result.flags)
        if result.blockers:
            reasons.append(f"blockers: {', '.join(result.blockers)}")
        c = result.dimensions["C"]
        if result.scoreable and c.raw < c_threshold:
            reasons.append(f"C raw {c.raw} is below {c_threshold}")
        if result.scoreable and c.assessed_max < c_coverage:
            reasons.append(f"C coverage {c.assessed_max}% is below {c_coverage}%")
        if reasons:
            excluded.append(Exclusion(result.organisation_id, tuple(reasons)))
            continue
        weighted = sum((result.dimensions[d].raw * w for d, w in chosen.items()), Fraction(0))
        entries.append(ShortlistEntry(result.organisation_id, weighted, result, _explain(result)))
    entries.sort(key=lambda e: (-e.weighted_score, e.organisation_id))
    return ShortlistRun(
        RUBRIC_VERSION, today, chosen, c_threshold, c_coverage, tuple(supported_ecosystems),
        tuple(entries), tuple(excluded),
    )  # fmt: skip
