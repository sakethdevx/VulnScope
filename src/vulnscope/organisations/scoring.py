"""Recognition scoring: rubric 0.1.1 as pure, exact functions (docs/recognition-scoring.md).

``score(record, today, supported_ecosystems)`` returns a :class:`ScoreResult`: per-criterion
outcomes with points, source URL and quote; per-dimension raw / assessed_max / coverage / range; and
blockers kept separate. Points use ``Fraction`` (half points are exact), coverage is integer points.

Rules that matter more than any single criterion:

* Draft and stale records are *not scoreable*: raw 0, assessed 0, flagged. Unverified claims cannot
  raise a score.
* ``unknown`` is never zero: it lowers coverage, not raw.
* A criterion is ``not earned`` only where the record positively says the thing is absent or false.
  An empty list means "none recorded", so it yields ``unknown``.

This module has no code that creates manifests, calls ScopeGuard, triggers discovery or contacts
anyone. A test enforces that by inspecting its imports.
"""

from __future__ import annotations

from collections.abc import Callable, Sequence
from dataclasses import dataclass, field
from datetime import date
from fractions import Fraction
from typing import Literal

from vulnscope.organisations.effective import STRENGTH, effective_commitments
from vulnscope.organisations.loader import effective_status
from vulnscope.organisations.models import Acknowledgement, Mechanism, OrganisationRecord

RUBRIC_VERSION = "0.1.1"
Outcome = Literal["earned", "not_earned", "unknown"]
DIMENSIONS = ("A", "B", "C", "D")

#: criterion id -> maximum points (dimension maxima must each total 100).
MAX_POINTS: dict[str, int] = {
    "A1": 40, "A2": 20, "A3": 10, "A4": 15, "A5": 10, "A6": 5,
    "B1": 50, "B2": 15, "B3": 15, "B4": 20,
    "C1": 30, "C2": 25, "C3": 15, "C4": 20, "C5": 10,
    "D1": 25, "D2": 25, "D3": 20, "D4": 20, "D5": 10,
}  # fmt: skip
PUBLIC_CREDIT_TYPES = {"hall_of_fame", "advisory_credit", "acknowledgements_page"}
NON_MONETARY_TYPES = {"letter_of_recognition", "swag"}
B1_STEPS = ((10, 50), (3, 40), (1, 25))  # (minimum count, points)


@dataclass(frozen=True)
class CriterionResult:
    id: str
    outcome: Outcome
    points: Fraction
    max_points: int
    explanation: str
    source_url: str | None = None
    quote: str | None = None


@dataclass(frozen=True)
class DimensionResult:
    name: str
    raw: Fraction
    assessed_max: int
    coverage_percent: int  # integer points of 100 assessed, i.e. assessed_max
    normalised: Fraction | None  # raw / assessed_max; None when nothing was assessed
    floor: Fraction
    ceiling: Fraction
    criteria: tuple[CriterionResult, ...]


@dataclass(frozen=True)
class ScoreResult:
    rubric_version: str
    organisation_id: str
    evaluated_on: date
    status: str  # draft | verified | stale
    scoreable: bool
    flags: tuple[str, ...]
    dimensions: dict[str, DimensionResult]
    blockers: tuple[str, ...]  # un-overridden blocker codes
    overridden_blockers: tuple[str, ...] = field(default=())

    def criterion(self, criterion_id: str) -> CriterionResult:
        return next(c for d in self.dimensions.values() for c in d.criteria if c.id == criterion_id)


# ----------------------------------------------------------------------------- helpers


def _res(
    cid: str, outcome: Outcome, points: Fraction | int, why: str, **kw: str | None
) -> CriterionResult:
    pts = Fraction(points) if outcome == "earned" else Fraction(0)
    return CriterionResult(cid, outcome, pts, MAX_POINTS[cid], why, **kw)


def _unknown(cid: str, why: str) -> CriterionResult:
    return _res(cid, "unknown", 0, why)


def months_before(day: date, months: int) -> date:
    """The date ``months`` calendar months earlier (day clamped to the month's length)."""
    index = day.year * 12 + (day.month - 1) - months
    year, month = divmod(index, 12)
    month += 1
    for d in (day.day, 30, 29, 28):
        try:
            return date(year, month, d)
        except ValueError:
            continue
    raise AssertionError("unreachable")  # pragma: no cover


def counts_in_window(ack: Acknowledgement, start: date, today: date) -> bool:
    """Whether an acknowledgement lies wholly inside ``[start, today]`` (rubric 0.1.1, item 2)."""
    if ack.published_on is not None:
        return start <= ack.published_on <= today
    period = ack.published_period
    assert period is not None  # exactly one is set; enforced by the record rules  # noqa: S101
    clipped_end = min(period.ends_on, today)
    return start <= period.starts_on <= clipped_end


def _commitment_outcome(
    cid: str,
    mechanisms: Sequence[Mechanism],
    effective: dict[str, str],
    label: str,
) -> CriterionResult:
    """Common rule for A1, A2, A3, A6: decided on the *effective* commitment."""
    if not mechanisms:
        return _unknown(cid, f"no {label} mechanism recorded; an empty list means none recorded")
    best = max(mechanisms, key=lambda m: STRENGTH[effective[m.id]])
    eff = effective[best.id]
    side = f"stated {best.commitment}, effective {eff}"
    full = MAX_POINTS[cid]
    if eff == "explicit":
        return _res(
            cid, "earned", full, f"{label}: {side}", source_url=best.source_url, quote=best.quote
        )
    if eff == "discretionary":
        return _res(
            cid, "earned", Fraction(full, 2), f"{label}: {side} (half points)",
            source_url=best.source_url, quote=best.quote,
        )  # fmt: skip
    if eff == "absent" and all(effective[m.id] == "absent" for m in mechanisms):
        return _res(cid, "not_earned", 0, f"{label}: {side}")
    return _unknown(cid, f"{label}: {side}; cannot be assessed")


# ----------------------------------------------------------------------------- dimension A


def _dimension_a(rec: OrganisationRecord, eff: dict[str, str]) -> list[CriterionResult]:
    mechs = rec.recognition_mechanisms
    credit = [m for m in mechs if m.type in PUBLIC_CREDIT_TYPES]
    cve = [m for m in mechs if m.type == "cve_credit"]
    tiered = [m for m in mechs if m.type in NON_MONETARY_TYPES or (m.tiers and m.type != "bounty")]
    bounty = [m for m in mechs if m.type == "bounty"]
    a4 = [m for m in mechs if m.opt_out_of_credit != "unknown"]
    return [
        _commitment_outcome("A1", credit, eff, "public credit"),
        _commitment_outcome("A2", cve, eff, "CVE credit"),
        _commitment_outcome("A3", tiered, eff, "tiers or non-monetary reward"),
        (
            _res(
                "A4", "earned", 15, "credit handling stated",
                source_url=a4[0].source_url, quote=a4[0].quote,
            )
            if a4
            else _unknown("A4", "no opt-out / credit handling stated")
        ),
        _unknown("A5", "the schema records no policy publication or revision date; needs a human"),
        _commitment_outcome("A6", bounty, eff, "bounty"),
    ]  # fmt: skip


# ----------------------------------------------------------------------------- dimension B


def _dimension_b(rec: OrganisationRecord, today: date) -> list[CriterionResult]:
    acks = rec.prior_acknowledgements
    start24, start12 = months_before(today, 24), months_before(today, 12)
    in24 = [a for a in acks if counts_in_window(a, start24, today)]
    in12 = [a for a in acks if counts_in_window(a, start12, today)]
    straddling = len(acks) - len(in24)
    note = (
        f"; {straddling} recorded entries fall outside or straddle the window" if straddling else ""
    )
    if in24:
        points = next(p for n, p in B1_STEPS if len(in24) >= n)
        b1 = _res(
            "B1", "earned", points, f"{len(in24)} acknowledgements in the last 24 months{note}"
        )
    else:
        why = "none recorded" if not acks else f"none inside the window{note}; list may be partial"
        b1 = _unknown("B1", f"no countable acknowledgement ({why})")
    b2 = _unknown("B2", "the schema carries no comparability flag; needs a human judgement")
    b3 = (
        _res("B3", "earned", 15, f"{len(in12)} acknowledgements in the last 12 months")
        if in12
        else _unknown("B3", "no acknowledgement wholly inside the last 12 months")
    )
    independent = [a for a in acks if a.independent is True]
    if independent:
        b4 = _res("B4", "earned", 20, "independently corroborated", source_url=independent[0].url)
    elif acks and all(a.independent is False for a in acks):
        b4 = _res("B4", "not_earned", 0, "all recorded acknowledgements are uncorroborated")
    else:
        b4 = _unknown("B4", "corroboration not assessed")
    return [b1, b2, b3, b4]


# ----------------------------------------------------------------------------- dimension C


def _dimension_c(rec: OrganisationRecord, supported: Sequence[str]) -> list[CriterionResult]:
    assets = rec.permitted_assets
    d = rec.disclosure_policy
    open_source = rec.identity.kind == "open-source-project" and any(
        s.kind == "security_policy" and s.retrieval_status in {"read_complete", "read_partial"}
        for s in rec.policy_sources
    )
    if assets:
        c1 = _res(
            "C1",
            "earned",
            30,
            f"{len(assets)} in-scope assets listed",
            source_url=assets[0].source_url,
            quote=assets[0].quote,
        )
    elif open_source:
        c1 = _res("C1", "earned", 30, "open-source project with a published security policy")
    else:
        c1 = _unknown("C1", "no in-scope assets recorded")
    whitebox = [a for a in assets if a.mode == "whitebox"]
    if whitebox and d.safe_harbour == "explicit":
        c2 = _res(
            "C2",
            "earned",
            25,
            "source-code analysis permitted and safe harbour stated",
            source_url=whitebox[0].source_url,
            quote=whitebox[0].quote,
        )
    elif whitebox and d.safe_harbour in {"implied", "absent"}:
        c2 = _res("C2", "not_earned", 0, f"whitebox permitted but safe harbour is {d.safe_harbour}")
    else:
        c2 = _unknown(
            "C2",
            "no whitebox permission with an assessed safe harbour (unspecified never earns C2)",
        )
    prohibited = rec.prohibited_activities
    c3 = (
        _res(
            "C3",
            "earned",
            15,
            f"{len(prohibited)} prohibited activities enumerated",
            source_url=prohibited[0].source_url,
            quote=prohibited[0].quote,
        )
        if prohibited
        else _unknown("C3", "no prohibited activities recorded")
    )
    wanted = {e.lower() for e in supported}
    have = {e.lower() for e in rec.identity.ecosystems}
    if not wanted or not have:
        c4 = _unknown("C4", "supported_ecosystems or the record's ecosystems are unknown")
    elif wanted & have:
        c4 = _res("C4", "earned", 20, f"ecosystem overlap: {sorted(wanted & have)}")
    else:
        c4 = _res("C4", "not_earned", 0, "no ecosystem overlap")
    c5 = (
        _res(
            "C5",
            "earned",
            10,
            "a whitebox asset allows local reproduction",
            source_url=whitebox[0].source_url,
            quote=whitebox[0].quote,
        )
        if whitebox
        else _unknown("C5", "no whitebox asset (unspecified never earns C5)")
    )
    return [c1, c2, c3, c4, c5]  # fmt: skip


# ----------------------------------------------------------------------------- dimension D


def _dimension_d(rec: OrganisationRecord) -> list[CriterionResult]:
    r, d = rec.reporting, rec.disclosure_policy
    if r.channels_status == "listed":
        d1 = _res("D1", "earned", 25, f"{len(r.channels)} reporting channel(s) listed")
    elif r.channels_status == "none_published":
        d1 = _res("D1", "not_earned", 0, "no reporting channel published")
    else:
        d1 = _unknown("D1", "channels not assessed")
    targets = r.response_targets
    published = [
        t for t in (targets.ack_days, targets.triage_days, targets.fix_days) if t != "unknown"
    ]
    d2 = (
        _res("D2", "earned", 25, "plain-day response target published (statements are not scored)")
        if published
        else _unknown("D2", "no plain-day response target recorded")
    )
    if d.coordinated_disclosure is True or d.disclosure_window_days != "unknown":
        d3 = _res(
            "D3",
            "earned",
            20,
            "coordinated disclosure policy or window published",
            source_url=d.policy_url,
        )
    elif d.coordinated_disclosure is False:
        d3 = _res("D3", "not_earned", 0, "no coordinated disclosure policy")
    else:
        d3 = _unknown("D3", "disclosure policy not assessed")
    evidence = rec.responsiveness_evidence
    d4 = (
        _res("D4", "earned", 20, "public responsiveness evidence", source_url=evidence[0].url)
        if evidence
        else _unknown("D4", "no responsiveness evidence recorded")
    )
    secure = any(c.encrypted is True for c in r.channels) or bool(
        r.pgp_fingerprint or r.pgp_key_url
    )
    if secure:
        d5 = _res("D5", "earned", 10, "secure channel available")
    elif r.channels and all(c.encrypted is False for c in r.channels):
        d5 = _res("D5", "not_earned", 0, "no channel is encrypted")
    else:
        d5 = _unknown("D5", "secure channel not established")
    return [d1, d2, d3, d4, d5]  # fmt: skip


# ----------------------------------------------------------------------------- assembly


def _dimension(name: str, criteria: list[CriterionResult], *, scoreable: bool) -> DimensionResult:
    if not scoreable:
        criteria = [
            CriterionResult(c.id, "unknown", Fraction(0), c.max_points, "record is not scoreable")
            for c in criteria
        ]
    raw = sum((c.points for c in criteria if c.outcome == "earned"), Fraction(0))
    assessed = sum(c.max_points for c in criteria if c.outcome != "unknown")
    normalised = raw / assessed if assessed else None
    return DimensionResult(
        name, raw, assessed, assessed, normalised, raw, raw + (100 - assessed), tuple(criteria)
    )


def score(
    record: OrganisationRecord, today: date, supported_ecosystems: Sequence[str] = ()
) -> ScoreResult:
    """Score one record on ``today``. Deterministic; reads nothing but its arguments."""
    status = effective_status(record, today)
    scoreable = status == "verified"
    flags = () if scoreable else (f"not scoreable: record is {status}",)
    eff = effective_commitments(record.recognition_mechanisms)
    builders: dict[str, Callable[[], list[CriterionResult]]] = {
        "A": lambda: _dimension_a(record, eff),
        "B": lambda: _dimension_b(record, today),
        "C": lambda: _dimension_c(record, supported_ecosystems),
        "D": lambda: _dimension_d(record),
    }
    dimensions = {n: _dimension(n, builders[n](), scoreable=scoreable) for n in DIMENSIONS}
    open_blockers = tuple(b.code for b in record.blockers if b.override is None)
    done = tuple(b.code for b in record.blockers if b.override is not None)
    return ScoreResult(
        RUBRIC_VERSION,
        record.identity.id,
        today,
        status,
        scoreable,
        flags,
        dimensions,
        open_blockers,
        done,
    )
