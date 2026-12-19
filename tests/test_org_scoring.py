"""Recognition scoring (rubric 0.1.1) and the shortlist builder, on synthetic verified records."""

from __future__ import annotations

import ast
import copy
import random
from datetime import date
from fractions import Fraction
from pathlib import Path
from typing import Any

import pytest

import vulnscope.organisations as organisations_pkg
from vulnscope.organisations.loader import load_records, parse_record
from vulnscope.organisations.scoring import (
    MAX_POINTS,
    RUBRIC_VERSION,
    counts_in_window,
    months_before,
    score,
)
from vulnscope.organisations.shortlist import build_shortlist

ROOT = Path(__file__).resolve().parents[1]
TODAY = date(2026, 12, 19)
SRC = "https://example.org/SECURITY.md"
F = Fraction


def blank(**overrides: Any) -> dict[str, Any]:
    """A verified record with nothing assessed: every criterion is unknown."""
    data = {
        "schema_version": "0.2",
        "identity": {
            "id": "synthetic", "name": "Synthetic", "kind": "company",
            "homepage": "https://example.org", "ecosystems": [],
        },
        "policy_sources": [
            {
                "kind": "security_policy", "url": SRC, "retrieval_status": "read_complete",
                "attempted_on": date(2026, 12, 18), "retrieved_on": date(2026, 12, 18),
                "retrieval_note": None, "content_sha256": None, "human_read_on": date(2026, 12, 18),
            }
        ],
        "disclosure_policy": {
            "policy_url": SRC, "coordinated_disclosure": "unknown", "disclosure_window_days": "unknown",
            "public_disclosure_permitted": "unknown", "safe_harbour": "unknown",
            "safe_harbour_quote": None, "requires_nda": "unknown", "requires_account_or_platform": "unknown",
        },
        "recognition_mechanisms": [], "prior_acknowledgements": [], "permitted_assets": [],
        "exclusions": [], "prohibited_activities": [], "eligibility_conditions": [],
        "reporting": {
            "channels_status": "unassessed", "channels": [], "pgp_fingerprint": None,
            "pgp_key_url": None, "expected_content": [], "language": "en",
            "response_targets": {"ack_days": "unknown", "triage_days": "unknown", "fix_days": "unknown"},
            "response_statements": [],
        },
        "responsiveness_evidence": [], "blockers": [], "correction_log": [],
        "verification": {
            "status": "verified", "verified_by": "A. Researcher", "verified_on": date(2026, 12, 18),
            "max_age_days": 180, "next_review_due": None, "prepared_with_ai": False, "notes": None,
        },
    }  # fmt: skip
    data.update(overrides)
    return copy.deepcopy(data)


def mechanism(mid: str, mtype: str, commitment: str, **kw: Any) -> dict[str, Any]:
    quoted = commitment in {"explicit", "discretionary"}
    return {
        "id": mid, "type": mtype, "commitment": commitment, "conditions": None, "depends_on": [],
        "conflicts_with": [], "tiers": [], "opt_out_of_credit": "unknown", "source_url": SRC,
        "quote": f"{mid} quote." if quoted else None, "retrieved_on": date(2026, 12, 18), **kw,
    }  # fmt: skip


def ack(**kw: Any) -> dict[str, Any]:
    base = {
        "kind": "advisory_credit", "url": SRC, "published_on": date(2026, 6, 1), "published_period": None,
        "credited_as": "unknown", "subject": None, "independent": "unknown", "observed_on": date(2026, 12, 18),
    }  # fmt: skip
    return {**base, **kw}


def asset(mode: str = "whitebox") -> dict[str, Any]:
    return {
        "asset": "https://github.com/e/r",
        "mode": mode,
        "quote": "In scope.",
        "source_url": SRC,
        "notes": None,
    }


def scored(data: dict[str, Any], **kw: Any):
    return score(parse_record(data, stem="synthetic", today=TODAY), TODAY, **kw)


def points(result, cid: str) -> Fraction:
    return result.criterion(cid).points


# ------------------------------------------------------------------ structure of the rubric


def test_dimension_maxima_sum_to_100_and_version_is_pinned() -> None:
    for letter in "ABCD":
        assert sum(v for k, v in MAX_POINTS.items() if k[0] == letter) == 100
    assert RUBRIC_VERSION == "0.1.1"
    assert {k: v for k, v in MAX_POINTS.items() if k[0] == "A"} == {
        "A1": 40, "A2": 20, "A3": 10, "A4": 15, "A5": 10, "A6": 5,
    }  # fmt: skip


def test_blank_verified_record_is_all_unknown_with_zero_coverage() -> None:
    result = scored(blank())
    assert result.scoreable
    for dim in result.dimensions.values():
        assert (dim.raw, dim.assessed_max, dim.normalised) == (0, 0, None)
        assert (dim.floor, dim.ceiling) == (0, 100)
        assert all(c.outcome == "unknown" for c in dim.criteria)


# ------------------------------------------------------------------ not scoreable


def test_draft_records_score_nothing_and_are_flagged() -> None:
    data = blank()
    data["verification"].update(status="draft", verified_by=None, verified_on=None)
    data["policy_sources"][0]["human_read_on"] = None
    data["recognition_mechanisms"] = [mechanism("hof", "hall_of_fame", "explicit")]
    result = scored(data)
    assert not result.scoreable
    assert result.status == "draft"
    assert result.flags == ("not scoreable: record is draft",)
    assert all(d.raw == 0 and d.assessed_max == 0 for d in result.dimensions.values())


def test_stale_records_score_nothing() -> None:
    data = blank()
    data["recognition_mechanisms"] = [mechanism("hof", "hall_of_fame", "explicit")]
    record = parse_record(data, stem="synthetic", today=TODAY)
    result = score(record, date(2027, 6, 17))  # 181 days after verification
    assert result.status == "stale"
    assert not result.scoreable
    assert result.dimensions["A"].raw == 0


def test_the_five_pilot_drafts_are_not_scoreable() -> None:
    for record in load_records(ROOT / "research" / "organisations", today=TODAY):
        result = score(record, TODAY)
        assert not result.scoreable
        assert sum(d.raw for d in result.dimensions.values()) == 0


# ------------------------------------------------------------------ dimension A


@pytest.mark.parametrize(
    ("cid", "mtype", "full"),
    [("A1", "hall_of_fame", 40), ("A2", "cve_credit", 20), ("A3", "swag", 10), ("A6", "bounty", 5)],
)
def test_commitment_criteria_explicit_discretionary_absent_unknown(
    cid: str, mtype: str, full: int
) -> None:
    def run(commitment: str):
        data = blank()
        data["recognition_mechanisms"] = [mechanism("m", mtype, commitment)]
        return scored(data).criterion(cid)

    assert (run("explicit").outcome, run("explicit").points) == ("earned", F(full))
    assert (run("discretionary").outcome, run("discretionary").points) == ("earned", F(full, 2))
    assert (run("absent").outcome, run("absent").points) == ("not_earned", 0)
    assert (run("unknown").outcome, run("unknown").points) == ("unknown", 0)


def test_discretionary_bounty_is_exactly_two_and_a_half() -> None:
    data = blank()
    data["recognition_mechanisms"] = [mechanism("b", "bounty", "discretionary")]
    assert points(scored(data), "A6") == F(5, 2)


def test_a1_uses_the_effective_commitment_not_the_stated_one() -> None:
    data = blank()
    data["recognition_mechanisms"] = [
        mechanism("hof", "hall_of_fame", "explicit", depends_on=["bounty"]),
        mechanism("bounty", "bounty", "discretionary"),
    ]
    result = scored(data)
    a1 = result.criterion("A1")
    assert a1.points == 20
    assert "stated explicit, effective discretionary" in a1.explanation
    assert a1.source_url == SRC
    assert a1.quote == "hof quote."


def test_dependency_on_unknown_leaves_the_criterion_unknown() -> None:
    data = blank()
    data["recognition_mechanisms"] = [
        mechanism("hof", "hall_of_fame", "explicit", depends_on=["bounty"]),
        mechanism("bounty", "bounty", "unknown"),
    ]
    assert scored(data).criterion("A1").outcome == "unknown"


def test_a1_takes_the_strongest_effective_public_credit_mechanism() -> None:
    data = blank()
    data["recognition_mechanisms"] = [
        mechanism("hof", "hall_of_fame", "discretionary"),
        mechanism("adv", "advisory_credit", "explicit"),
    ]
    assert points(scored(data), "A1") == 40


def test_a3_counts_tiered_non_bounty_mechanisms_but_not_a_tiered_bounty() -> None:
    data = blank()
    data["recognition_mechanisms"] = [mechanism("cert", "other", "discretionary", tiers=["Gold"])]
    assert points(scored(data), "A3") == 5
    data["recognition_mechanisms"] = [mechanism("b", "bounty", "explicit", tiers=["P1", "P2"])]
    assert scored(data).criterion("A3").outcome == "unknown"


def test_a4_and_a5() -> None:
    data = blank()
    data["recognition_mechanisms"] = [
        mechanism("hof", "hall_of_fame", "explicit", opt_out_of_credit=True)
    ]
    result = scored(data)
    assert points(result, "A4") == 15
    assert result.criterion("A5").outcome == "unknown"  # no policy date in the schema
    data["recognition_mechanisms"] = [mechanism("hof", "hall_of_fame", "unknown")]
    assert scored(data).criterion("A4").outcome == "unknown"


def test_normalisation_worked_example_from_the_rubric() -> None:
    data = blank()
    data["recognition_mechanisms"] = [
        mechanism("hof", "hall_of_fame", "explicit"),
        mechanism("cve", "cve_credit", "absent"),
    ]
    a = scored(data).dimensions["A"]
    assert a.raw == 40
    assert a.assessed_max == 60
    assert a.coverage_percent == 60
    assert a.normalised == F(2, 3)
    assert (a.floor, a.ceiling) == (40, 80)


# ------------------------------------------------------------------ dimension B


@pytest.mark.parametrize(
    ("count", "expected"), [(0, 0), (1, 25), (2, 25), (3, 40), (9, 40), (10, 50), (14, 50)]
)
def test_b1_steps_and_saturation(count: int, expected: int) -> None:
    data = blank()
    data["prior_acknowledgements"] = [ack(published_on=date(2026, 6, 1)) for _ in range(count)]
    result = scored(data)
    assert points(result, "B1") == expected
    assert result.criterion("B1").outcome == ("earned" if count else "unknown")


def test_acknowledgement_windows() -> None:
    assert months_before(date(2026, 12, 19), 24) == date(2024, 12, 19)
    assert months_before(date(2026, 3, 31), 1) == date(2026, 2, 28)
    assert months_before(date(2024, 3, 31), 1) == date(2024, 2, 29)
    data = blank()
    data["prior_acknowledgements"] = [
        ack(published_on=date(2024, 12, 18)),  # one day too old for B1
        ack(published_on=date(2024, 12, 19)),  # exactly on the edge: counts
    ]
    assert points(scored(data), "B1") == 25
    assert points(scored(data), "B3") == 0  # neither within 12 months
    data["prior_acknowledgements"] = [ack(published_on=date(2025, 12, 19))]
    assert points(scored(data), "B3") == 15
    data["prior_acknowledgements"] = [ack(published_on=date(2025, 12, 18))]
    assert points(scored(data), "B3") == 0


def period(start: date, end: date, text: str = "p") -> dict[str, Any]:
    return {"as_printed": text, "starts_on": start, "ends_on": end}


def test_period_acknowledgements_count_only_when_wholly_inside_the_window() -> None:
    start24, start12 = months_before(TODAY, 24), months_before(TODAY, 12)
    inside = ack(published_on=None, published_period=period(date(2026, 1, 1), date(2026, 12, 31)))
    assert counts_in_window(parse_ack(inside), start24, TODAY)
    assert counts_in_window(parse_ack(inside), start12, TODAY)  # future end clipped to today
    straddles = ack(
        published_on=None, published_period=period(date(2024, 1, 1), date(2024, 12, 31))
    )
    assert not counts_in_window(parse_ack(straddles), start24, TODAY)
    year_2025 = ack(
        published_on=None, published_period=period(date(2025, 1, 1), date(2025, 12, 31))
    )
    assert counts_in_window(parse_ack(year_2025), start24, TODAY)
    assert not counts_in_window(parse_ack(year_2025), start12, TODAY)  # straddles the 12-month edge
    future = ack(published_on=None, published_period=period(date(2027, 1, 1), date(2027, 12, 31)))
    assert not counts_in_window(parse_ack(future), start24, TODAY)


def parse_ack(raw: dict[str, Any]):
    from vulnscope.organisations.models import Acknowledgement

    return Acknowledgement.model_validate(raw)


def test_period_straddling_is_explained_and_does_not_score() -> None:
    data = blank()
    data["prior_acknowledgements"] = [
        ack(published_on=None, published_period=period(date(2024, 1, 1), date(2024, 12, 31)))
    ]
    b1 = scored(data).criterion("B1")
    assert b1.outcome == "unknown"
    assert "outside or straddle" in b1.explanation


def test_b2_is_always_unknown_and_b4_follows_corroboration() -> None:
    data = blank()
    data["prior_acknowledgements"] = [ack(independent=True)]
    result = scored(data)
    assert result.criterion("B2").outcome == "unknown"
    assert points(result, "B4") == 20
    data["prior_acknowledgements"] = [ack(independent=False)]
    assert scored(data).criterion("B4").outcome == "not_earned"
    data["prior_acknowledgements"] = [ack(independent="unknown")]
    assert scored(data).criterion("B4").outcome == "unknown"


# ------------------------------------------------------------------ dimension C


def test_c1_to_c5() -> None:
    data = blank()
    data["permitted_assets"] = [asset("unspecified")]
    result = scored(data)
    assert points(result, "C1") == 30  # unspecified supports C1
    assert result.criterion("C2").outcome == "unknown"  # but never C2
    assert result.criterion("C5").outcome == "unknown"  # nor C5
    data["permitted_assets"] = [asset("whitebox")]
    data["disclosure_policy"].update(safe_harbour="explicit", safe_harbour_quote="We will not sue.")
    result = scored(data)
    assert (points(result, "C2"), points(result, "C5")) == (25, 10)
    data["disclosure_policy"].update(safe_harbour="absent", safe_harbour_quote=None)
    assert scored(data).criterion("C2").outcome == "not_earned"
    data["disclosure_policy"].update(safe_harbour="unknown")
    assert scored(data).criterion("C2").outcome == "unknown"
    data["prohibited_activities"] = [{"activity": "dos", "quote": "No DoS.", "source_url": SRC}]
    assert points(scored(data), "C3") == 15


def test_c1_for_an_open_source_project_with_a_security_policy() -> None:
    data = blank()
    data["identity"]["kind"] = "open-source-project"
    assert points(scored(data), "C1") == 30


def test_c4_depends_on_supported_ecosystems() -> None:
    data = blank()
    data["identity"]["ecosystems"] = ["python"]
    assert scored(data).criterion("C4").outcome == "unknown"
    assert scored(data, supported_ecosystems=["Python"]).criterion("C4").points == 20
    assert scored(data, supported_ecosystems=["go"]).criterion("C4").outcome == "not_earned"
    data["identity"]["ecosystems"] = []
    assert scored(data, supported_ecosystems=["python"]).criterion("C4").outcome == "unknown"


# ------------------------------------------------------------------ dimension D


def test_d_criteria() -> None:
    data = blank()
    data["reporting"].update(
        channels_status="listed",
        channels=[{"kind": "email", "address_or_url": "s@example.org", "encrypted": True}],
    )
    data["reporting"]["response_targets"]["ack_days"] = 5
    data["disclosure_policy"].update(coordinated_disclosure=True)
    data["responsiveness_evidence"] = [
        {
            "url": SRC,
            "metric": "median_days_to_fix",
            "value": "10",
            "observed_on": date(2026, 12, 18),
        }
    ]
    result = scored(data)
    assert [points(result, c) for c in ("D1", "D2", "D3", "D4", "D5")] == [25, 25, 20, 20, 10]
    assert result.dimensions["D"].raw == 100


def test_d_not_earned_and_unknown_cases() -> None:
    data = blank()
    data["reporting"]["channels_status"] = "none_published"
    data["blockers"] = [
        {"code": "no-reporting-channel", "quote": "Q.", "source_url": SRC, "override": None}
    ]
    result = scored(data)
    assert result.criterion("D1").outcome == "not_earned"
    assert result.criterion("D2").outcome == "unknown"
    data = blank()
    data["disclosure_policy"]["coordinated_disclosure"] = False
    assert scored(data).criterion("D3").outcome == "not_earned"


def test_response_statements_are_not_scored() -> None:
    data = blank()
    data["reporting"]["response_statements"] = [
        {"stage": "triage", "days": 3, "day_type": "calendar", "strength": "commitment", "quote": "3 days.", "source_url": SRC}
    ]  # fmt: skip
    assert scored(data).criterion("D2").outcome == "unknown"


# ------------------------------------------------------------------ properties


def test_raw_is_monotonic_when_evidence_is_added() -> None:
    additions = [
        lambda d: d["recognition_mechanisms"].append(mechanism("hof", "hall_of_fame", "explicit", opt_out_of_credit=False)),
        lambda d: d["recognition_mechanisms"].append(mechanism("b", "bounty", "discretionary")),
        lambda d: d["recognition_mechanisms"].append(mechanism("cve", "cve_credit", "absent")),
        lambda d: d["prior_acknowledgements"].extend(ack() for _ in range(4)),
        lambda d: d["permitted_assets"].append(asset("whitebox")),
        lambda d: d["disclosure_policy"].update(safe_harbour="explicit", safe_harbour_quote="No suit."),
        lambda d: d["prohibited_activities"].append({"activity": "dos", "quote": "No.", "source_url": SRC}),
        lambda d: d["reporting"].update(channels_status="listed", channels=[{"kind": "form", "address_or_url": "u", "encrypted": True}]),
        lambda d: d["disclosure_policy"].update(coordinated_disclosure=True),
    ]  # fmt: skip
    rng = random.Random(3)
    for _ in range(40):
        order = rng.sample(additions, len(additions))
        data = blank()
        last = {k: F(0) for k in "ABCD"}
        for add in order:
            add(data)
            result = scored(data)
            for letter, dim in result.dimensions.items():
                assert dim.raw >= last[letter], (letter, dim.raw, last[letter])
                last[letter] = dim.raw


def test_scoring_is_deterministic_and_pure() -> None:
    data = blank()
    data["recognition_mechanisms"] = [mechanism("hof", "hall_of_fame", "explicit")]
    first, second = scored(data), scored(copy.deepcopy(data))
    assert first == second


# ------------------------------------------------------------------ blockers and shortlist


def passing(org_id: str = "synthetic", **extra: Any) -> dict[str, Any]:
    """A verified record that passes the default C gate (C raw 80, coverage 80)."""
    data = blank()
    data["identity"]["id"] = org_id
    data["permitted_assets"] = [asset("whitebox")]
    data["disclosure_policy"].update(safe_harbour="explicit", safe_harbour_quote="No suit.")
    data["prohibited_activities"] = [{"activity": "dos", "quote": "No DoS.", "source_url": SRC}]
    data.update(extra)
    return data


def build(*datas: dict[str, Any], **kw: Any):
    records = [parse_record(d, stem=d["identity"]["id"], today=TODAY) for d in datas]
    return build_shortlist(records, TODAY, **kw)


def test_passing_record_is_shortlisted_with_explanations() -> None:
    run = build(passing())
    assert [e.organisation_id for e in run.entries] == ["synthetic"]
    text = "\n".join(run.entries[0].explanation)
    assert "C1 +30" in text
    assert "'In scope.' [https://example.org/SECURITY.md]" in text
    assert run.rubric_version == "0.1.1"
    assert dict(run.weights) == {"A": 1, "B": 1, "D": 0}


def test_c_gate_needs_raw_and_coverage() -> None:
    weak = passing()
    weak["prohibited_activities"] = []
    weak["disclosure_policy"].update(safe_harbour="unknown", safe_harbour_quote=None)
    run = build(weak)
    assert not run.entries
    assert any("C raw" in r or "C coverage" in r for r in run.excluded[0].reasons)
    # raw high enough but coverage below 80 (C3 unknown)
    low_cov = passing()
    low_cov["prohibited_activities"] = []
    run = build(low_cov)
    assert any("coverage" in r for r in run.excluded[0].reasons)


def test_default_gate_attains_exactly_80_percent_coverage_while_c4_is_unknown() -> None:
    result = score(parse_record(passing(), stem="synthetic", today=TODAY), TODAY)
    assert result.dimensions["C"].assessed_max == 80
    assert result.dimensions["C"].raw == 80


def test_blockers_exclude_until_a_human_overrides() -> None:
    blocked = passing(
        blockers=[
            {"code": "nda-required", "quote": "NDA first.", "source_url": SRC, "override": None}
        ]
    )
    run = build(blocked)
    assert not run.entries
    assert "blockers: nda-required" in run.excluded[0].reasons
    overridden = copy.deepcopy(blocked)
    overridden["blockers"][0]["override"] = {
        "by": "A. Researcher",
        "on": date(2026, 12, 19),
        "reason": "Read it.",
    }
    assert [e.organisation_id for e in build(overridden).entries] == ["synthetic"]


def test_drafts_are_excluded_from_the_shortlist() -> None:
    draft = passing()
    draft["verification"].update(status="draft", verified_by=None, verified_on=None)
    draft["policy_sources"][0]["human_read_on"] = None
    run = build(draft)
    assert run.entries == ()
    assert run.excluded[0].reasons == ("not scoreable: record is draft",)


def test_ordering_follows_stored_weights_and_ties_break_by_id() -> None:
    rich_a = passing("org-a")
    rich_a["recognition_mechanisms"] = [mechanism("hof", "hall_of_fame", "explicit")]  # A1 +40
    rich_b = passing("org-b")
    rich_b["prior_acknowledgements"] = [
        ack(published_on=date(2026, 6, 1)) for _ in range(10)
    ]  # B1 +50
    plain = passing("org-c")
    default = build(plain, rich_a, rich_b)
    assert [e.organisation_id for e in default.entries] == ["org-b", "org-a", "org-c"]
    a_heavy = build(plain, rich_a, rich_b, weights={"A": 5, "B": 1, "D": 0})
    assert [e.organisation_id for e in a_heavy.entries][:2] == ["org-a", "org-b"]
    assert dict(a_heavy.weights) == {"A": 5, "B": 1, "D": 0}
    tie = build(passing("zz"), passing("aa"))
    assert [e.organisation_id for e in tie.entries] == ["aa", "zz"]


@pytest.mark.parametrize("weights", [{"C": 1}, {"A": -1}])
def test_bad_weights_are_refused(weights: dict[str, int]) -> None:
    with pytest.raises(ValueError, match="weights"):
        build(passing(), weights=weights)


def test_pilot_records_produce_an_empty_shortlist_with_reasons() -> None:
    run = build_shortlist(load_records(ROOT / "research" / "organisations", today=TODAY), TODAY)
    assert run.entries == ()
    assert len(run.excluded) == 5


# ------------------------------------------------------------------ guardrail


FORBIDDEN_MODULES = (
    "vulnscope.core.guard",
    "vulnscope.core.manifest",
    "vulnscope.discovery",
    "vulnscope.analysis",
    "vulnscope.findings",
    "subprocess",
    "socket",
    "http",
    "urllib",
    "requests",
    "httpx",
    "smtplib",
)
FORBIDDEN_NAMES = {
    "ScopeGuard",
    "ScopeManifest",
    "parse_manifest",
    "load_manifest",
    "load_manifests",
    "Decision",
}


def guardrail_hits(source: str) -> list[str]:
    hits: list[str] = []
    for node in ast.walk(ast.parse(source)):
        if isinstance(node, ast.Import):
            hits += [a.name for a in node.names if a.name.startswith(FORBIDDEN_MODULES)]
        elif isinstance(node, ast.ImportFrom) and node.module:
            if node.module.startswith(FORBIDDEN_MODULES):
                hits.append(node.module)
        elif isinstance(node, ast.Name) and node.id in FORBIDDEN_NAMES:
            hits.append(node.id)
        elif isinstance(node, ast.Attribute) and node.attr in FORBIDDEN_NAMES:
            hits.append(node.attr)
    return hits


def test_organisations_has_no_path_to_manifests_the_guard_or_discovery() -> None:
    offenders = {}
    for path in Path(organisations_pkg.__file__).parent.glob("*.py"):
        hits = guardrail_hits(path.read_text(encoding="utf-8"))
        if hits:
            offenders[path.name] = hits
    assert not offenders, offenders


@pytest.mark.parametrize(
    "source",
    [
        "from vulnscope.core.guard import ScopeGuard",
        "import vulnscope.core.manifest",
        "from vulnscope.core.manifest import parse_manifest",
        "import vulnscope.discovery",
        "import subprocess",
        "x = ScopeManifest",
        "core.load_manifests(d)",
    ],
)
def test_guardrail_detector_fires(source: str) -> None:
    assert guardrail_hits(source)
