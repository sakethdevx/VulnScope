"""Organisation record validation (schema v0.2 rules), effective commitment and staleness."""

from __future__ import annotations

import copy
import itertools
import random
from datetime import date
from pathlib import Path
from typing import Any

import pytest

from vulnscope.core.errors import HumanApprovalRequired
from vulnscope.core.lifecycle import Actor, ActorKind
from vulnscope.core.yamlio import load_yaml_file, load_yaml_text
from vulnscope.organisations.effective import effective_commitments
from vulnscope.organisations.errors import RecordError
from vulnscope.organisations.loader import (
    effective_status,
    load_record,
    load_records,
    parse_record,
    verify_record,
)
from vulnscope.organisations.models import Mechanism

ROOT = Path(__file__).resolve().parents[1]
EXAMPLE = ROOT / "docs" / "schemas" / "example.organisation.yaml"
RESEARCH = ROOT / "research" / "organisations"
TODAY = date(2026, 12, 19)
HUMAN = Actor(ActorKind.HUMAN, "A. Researcher")
SRC = "https://example.org/SECURITY.md"


def example() -> dict[str, Any]:
    return copy.deepcopy(load_yaml_file(EXAMPLE))


def parse(data: dict[str, Any], stem: str = "example-org", today: date = TODAY):
    return parse_record(data, stem=stem, today=today)


def make_verified(data: dict[str, Any] | None = None) -> dict[str, Any]:
    """The example, made verified by 'a human' (every cited source read by a human)."""
    data = data or example()
    for source in data["policy_sources"]:
        if source["retrieval_status"] == "read_complete":
            source["human_read_on"] = date(2026, 12, 18)
    data["verification"].update(status="verified", verified_by="A. Researcher")
    data["verification"]["verified_on"] = date(2026, 12, 18)
    return data


def problems_of(data: dict[str, Any], **kw: Any) -> str:
    with pytest.raises(RecordError) as caught:
        parse(data, **kw)
    return str(caught.value)


# ------------------------------------------------------------------ acceptance


def test_example_is_accepted() -> None:
    assert parse(example()).identity.id == "example-org"


def test_example_verified_variant_is_accepted() -> None:
    assert parse(make_verified()).verification.status == "verified"


def test_the_five_pilot_records_validate_and_are_still_drafts() -> None:
    records = load_records(RESEARCH, today=TODAY)
    assert {r.identity.id for r in records} == {
        "who",
        "impactguru",
        "zepto",
        "paytm",
        "act-fibernet",
    }
    for record in records:
        assert record.verification.status == "draft"
        assert record.verification.verified_by is None
        assert all(s.human_read_on is None for s in record.policy_sources)
        assert effective_status(record, TODAY) == "draft"


def test_zepto_stays_unreadable_with_nothing_claimed() -> None:
    zepto = load_record(RESEARCH / "zepto.yaml", today=TODAY)
    assert [s.retrieval_status for s in zepto.policy_sources] == ["unreadable"]
    assert {m.commitment for m in zepto.recognition_mechanisms} == {"unknown"}


def test_load_records_ignores_missing_directory(tmp_path: Path) -> None:
    assert load_records(tmp_path / "none") == []


# ------------------------------------------------------------------ structure and values


@pytest.mark.parametrize("bad", ["yes", "no", "on", "off", "y", "n", "true", "false", 0, 1, None])
def test_tri_state_rejects_everything_but_true_false_unknown(bad: Any) -> None:
    data = example()
    data["disclosure_policy"]["requires_nda"] = bad
    assert "requires_nda" in problems_of(data)


@pytest.mark.parametrize("good", [True, False, "unknown"])
def test_tri_state_accepts_exact_values(good: Any) -> None:
    data = example()
    data["disclosure_policy"]["requires_nda"] = good
    assert parse(data).disclosure_policy.requires_nda == good


def test_unquoted_yes_in_a_yaml_file_is_rejected_with_a_hint(tmp_path: Path) -> None:
    text = EXAMPLE.read_text(encoding="utf-8").replace("requires_nda: false", "requires_nda: no")
    path = tmp_path / "example-org.yaml"
    path.write_text(text, encoding="utf-8")
    with pytest.raises(RecordError, match="use true, false or unknown"):
        load_record(path, today=TODAY)


def test_unknown_and_stored_derived_keys_are_rejected() -> None:
    data = example()
    data["recognition_mechanisms"][0]["effective_commitment"] = "explicit"
    assert "effective_commitment" in problems_of(data)
    data = example()
    data["surprise"] = 1
    assert "surprise" in problems_of(data)


@pytest.mark.parametrize("version", [None, "0.1", "0.3", 0.2, "v0.2"])
def test_schema_version_must_be_known(version: Any) -> None:
    data = example()
    if version is None:
        del data["schema_version"]
    else:
        data["schema_version"] = version
    assert "schema_version" in problems_of(data)


def test_stored_stale_status_is_rejected() -> None:
    data = example()
    data["verification"]["status"] = "stale"
    assert "status" in problems_of(data)


@pytest.mark.parametrize(
    ("path", "value"),
    [
        (("identity", "kind"), "none"),
        (("recognition_mechanisms", 0, "commitment"), "no"),
        (("recognition_mechanisms", 0, "type"), "trophy"),
        (("permitted_assets", 0, "mode"), "greybox"),
        (("disclosure_policy", "public_disclosure_permitted"), "maybe"),
        (("reporting", "channels_status"), "none"),
        (("correction_log", 0, "kind"), "typo"),
    ],
)
def test_closed_enums(path: tuple, value: Any) -> None:
    data = example()
    node: Any = data
    for key in path[:-1]:
        node = node[key]
    node[path[-1]] = value
    assert path[-1] in problems_of(data)


def test_dates_must_be_dates_not_strings_and_not_in_the_future() -> None:
    data = example()
    data["policy_sources"][0]["retrieved_on"] = "2026-12-18"
    assert "retrieved_on" in problems_of(data)
    data = example()
    data["policy_sources"][0]["retrieved_on"] = date(2027, 1, 1)
    assert "future" in problems_of(data)
    data = example()
    data["prior_acknowledgements"][0]["published_on"] = date(2027, 1, 1)
    assert "future" in problems_of(data)


def test_identity_id_must_equal_the_file_name() -> None:
    assert "file name" in problems_of(example(), stem="other-name")


# ------------------------------------------------------------------ cross-field rules


def test_commitment_quote_rules() -> None:
    data = example()
    data["recognition_mechanisms"][0]["quote"] = None
    assert "needs a quote" in problems_of(data)
    data = example()
    data["recognition_mechanisms"][0]["retrieved_on"] = None
    assert "retrieved_on" in problems_of(data)
    data = example()
    data["recognition_mechanisms"][1]["quote"] = "We pay nothing."  # absent must have null quote
    assert "quote: null" in problems_of(data)


def test_unknown_commitment_may_have_null_retrieved_on() -> None:
    data = example()
    data["recognition_mechanisms"][1].update(commitment="unknown", retrieved_on=None)
    assert parse(data)


def test_safe_harbour_needs_a_quote() -> None:
    data = example()
    data["disclosure_policy"]["safe_harbour_quote"] = None
    assert "safe_harbour_quote" in problems_of(data)
    data = example()
    data["disclosure_policy"].update(safe_harbour="unknown")
    assert "safe_harbour_quote is set" in problems_of(data)


def test_claims_must_cite_a_source_that_was_read() -> None:
    data = example()
    data["permitted_assets"][0]["source_url"] = "https://elsewhere.example/policy"
    assert "not in policy_sources" in problems_of(data)
    data = example()
    data["exclusions"][0]["source_url"] = "https://example.org/terms.pdf"  # not_attempted
    assert "was not read" in problems_of(data)


@pytest.mark.parametrize(
    ("changes", "fragment"),
    [
        (
            {"retrieval_status": "read_complete", "retrieved_on": None},
            "needs attempted_on and retrieved_on",
        ),
        ({"retrieval_status": "read_partial"}, "needs a retrieval_note"),
        ({"retrieval_status": "unreadable", "retrieval_note": "HTTP 202"}, "unreadable needs"),
        (
            {"retrieval_status": "not_attempted", "retrieved_on": date(2026, 12, 18)},
            "not_attempted must",
        ),
        (
            {"retrieval_status": "not_attempted", "human_read_on": date(2026, 12, 18)},
            "was not read",
        ),
    ],
)
def test_source_retrieval_rules(changes: dict, fragment: str) -> None:
    data = example()
    data["policy_sources"][0].update(changes)
    data["recognition_mechanisms"] = []
    data["permitted_assets"] = []
    data["exclusions"] = []
    data["prohibited_activities"] = []
    data["eligibility_conditions"] = []
    data["reporting"]["response_statements"] = []
    data["disclosure_policy"].update(safe_harbour="unknown", safe_harbour_quote=None)
    data["correction_log"] = []
    assert fragment in problems_of(data)


def test_reporting_channel_rules() -> None:
    data = example()
    data["reporting"]["channels"] = []
    assert "needs at least one channel" in problems_of(data)
    data = example()
    data["reporting"]["channels_status"] = "unassessed"
    assert "requires channels: []" in problems_of(data)
    data = example()
    data["reporting"].update(channels_status="none_published", channels=[])
    assert "no-reporting-channel" in problems_of(data)
    data["blockers"] = [
        {"code": "no-reporting-channel", "quote": "Q.", "source_url": SRC, "override": None}
    ]
    assert parse(data)


def test_acknowledgement_needs_exactly_one_date_form() -> None:
    data = example()
    data["prior_acknowledgements"][0]["published_period"] = data["prior_acknowledgements"][1][
        "published_period"
    ]
    assert "exactly one" in problems_of(data)
    data = example()
    data["prior_acknowledgements"][1]["published_period"] = None
    assert "exactly one" in problems_of(data)
    data = example()
    data["prior_acknowledgements"][1]["published_period"]["ends_on"] = date(2025, 1, 1)
    assert "starts after it ends" in problems_of(data)


# ------------------------------------------------------------------ relationships


def add_mechanism(data: dict, mid: str, mtype: str, commitment: str, **kw: Any) -> None:
    quote = None if commitment in {"absent", "unknown"} else f"{mid} statement."
    data["recognition_mechanisms"].append(
        {
            "id": mid, "type": mtype, "commitment": commitment, "conditions": None,
            "depends_on": [], "conflicts_with": [], "tiers": [], "opt_out_of_credit": "unknown",
            "source_url": SRC, "quote": quote, "retrieved_on": date(2026, 12, 18), **kw,
        }
    )  # fmt: skip


@pytest.mark.parametrize(
    ("mutate", "fragment"),
    [
        (lambda d: add_mechanism(d, "advisory-credit", "swag", "explicit"), "not unique"),
        (lambda d: d["recognition_mechanisms"][0].update(depends_on=["nope"]), "missing id 'nope'"),
        (
            lambda d: d["recognition_mechanisms"][0].update(conflicts_with=["nope"]),
            "missing id 'nope'",
        ),
        (
            lambda d: d["recognition_mechanisms"][0].update(depends_on=["advisory-credit"]),
            "lists itself",
        ),
        (
            lambda d: d["recognition_mechanisms"][0].update(conflicts_with=["advisory-credit"]),
            "lists itself",
        ),
        (
            lambda d: (
                d["recognition_mechanisms"][0].update(depends_on=["bounty"]),
                d["recognition_mechanisms"][1].update(depends_on=["advisory-credit"]),
            ),
            "cycle",
        ),
        (
            lambda d: d["recognition_mechanisms"][2].update(depends_on=["hall-of-fame"]),
            "lists itself",
        ),
        (
            lambda d: d["recognition_mechanisms"][0].update(conflicts_with=["bounty"]),
            "not reciprocal",
        ),
        (
            lambda d: (
                d["recognition_mechanisms"][0].update(conflicts_with=["bounty"]),
                d["recognition_mechanisms"][1].update(conflicts_with=["advisory-credit"]),
            ),
            "different types",
        ),
        (
            lambda d: d["recognition_mechanisms"][2].update(conflicts_with=["bounty"]),
            "both depends on and conflicts",
        ),
    ],
)
def test_relationship_rules(mutate: Any, fragment: str) -> None:
    data = example()
    mutate(data)
    assert fragment in problems_of(data)


def test_longer_dependency_cycle_is_reported_with_its_path() -> None:
    data = example()
    mech = data["recognition_mechanisms"]
    mech[0]["depends_on"] = ["bounty"]
    mech[1]["depends_on"] = ["hall-of-fame"]
    mech[2]["depends_on"] = ["advisory-credit"]
    message = problems_of(data)
    assert "cycle" in message
    assert "advisory-credit -> bounty -> hall-of-fame -> advisory-credit" in message


def test_reciprocal_same_type_conflict_is_accepted() -> None:
    data = example()
    add_mechanism(data, "bounty-a", "bounty", "explicit", conflicts_with=["bounty-b"])
    add_mechanism(data, "bounty-b", "bounty", "discretionary", conflicts_with=["bounty-a"])
    assert parse(data)


# ------------------------------------------------------------------ effective commitment


def mech(mid: str, commitment: str, **kw: Any) -> Mechanism:
    return Mechanism(
        id=mid, type="bounty", commitment=commitment, conditions=None, depends_on=kw.get("depends_on", []),
        conflicts_with=kw.get("conflicts_with", []), tiers=[], opt_out_of_credit="unknown",
        source_url=SRC, quote=None, retrieved_on=None,
    )  # fmt: skip


def test_schema_worked_examples() -> None:
    one = effective_commitments(
        [mech("hof", "explicit", depends_on=["bounty"]), mech("bounty", "discretionary")]
    )
    assert one == {"hof": "discretionary", "bounty": "discretionary"}
    two = effective_commitments(
        [
            mech("a", "explicit", conflicts_with=["b"]),
            mech("b", "discretionary", conflicts_with=["a"]),
        ]
    )
    assert two == {"a": "discretionary", "b": "discretionary"}
    three = effective_commitments(
        [mech("swag", "explicit", depends_on=["bounty"]), mech("bounty", "unknown")]
    )
    assert three["swag"] == "unknown"
    assert (
        effective_commitments([mech("x", "explicit", depends_on=["y"]), mech("y", "absent")])["x"]
        == "absent"
    )


def test_effective_is_never_stronger_than_reach_and_ignores_order() -> None:
    items = [
        mech("a", "explicit", depends_on=["b"]),
        mech("b", "discretionary", conflicts_with=["c"]),
        mech("c", "explicit", conflicts_with=["b"]),
        mech("d", "explicit"),
    ]
    expected = effective_commitments(items)
    assert expected == {
        "a": "discretionary", "b": "discretionary", "c": "discretionary", "d": "explicit"
    }  # fmt: skip
    for order in itertools.permutations(items):
        assert effective_commitments(list(order)) == expected


def test_dependency_does_not_flow_backwards() -> None:
    result = effective_commitments(
        [mech("bounty", "explicit"), mech("cert", "discretionary", depends_on=["bounty"])]
    )
    assert result == {"bounty": "explicit", "cert": "discretionary"}


def test_pilot_effective_commitments_for_impactguru_and_act() -> None:
    ig = load_record(RESEARCH / "impactguru.yaml", today=TODAY)
    effective = effective_commitments(ig.recognition_mechanisms)
    assert {m.id: m.commitment for m in ig.recognition_mechanisms}["hall-of-fame"] == "explicit"
    assert effective == {
        "bounty": "discretionary",
        "hall-of-fame": "discretionary",
        "certificate": "discretionary",
    }
    act = load_record(RESEARCH / "act-fibernet.yaml", today=TODAY)
    act_eff = effective_commitments(act.recognition_mechanisms)
    assert act_eff["bounty-award-schedule"] == "discretionary"
    assert act_eff["hall-of-fame"] == "unknown"


# ------------------------------------------------------------------ verification rules


def test_verified_needs_a_human_and_dates() -> None:
    data = make_verified()
    data["verification"]["verified_by"] = None
    assert "verified_by" in problems_of(data)
    data = make_verified()
    data["verification"]["verified_on"] = None
    assert "verified_on" in problems_of(data)


def test_verified_needs_human_read_on_for_every_cited_source() -> None:
    data = make_verified()
    data["policy_sources"][0]["human_read_on"] = None
    assert "no human_read_on" in problems_of(data)


def test_verified_on_may_not_precede_human_read_on() -> None:
    data = make_verified()
    data["policy_sources"][0]["human_read_on"] = date(2026, 12, 19)
    assert "earlier than human_read_on" in problems_of(data)


def test_verified_needs_cited_sources_read_complete() -> None:
    data = make_verified()
    data["policy_sources"][0].update(retrieval_status="read_partial", retrieval_note="about half")
    assert "not read_complete" in problems_of(data)


def test_ai_preparation_gives_no_exception() -> None:
    data = make_verified()
    data["verification"]["prepared_with_ai"] = True
    data["policy_sources"][0]["human_read_on"] = None
    assert "no human_read_on" in problems_of(data)


@pytest.mark.parametrize("name", ["claude", "AI assistant", "ci-bot", "system", "GPT-5"])
def test_automated_actors_cannot_be_verified_by(name: str) -> None:
    data = make_verified()
    data["verification"]["verified_by"] = name
    assert "automated actor" in problems_of(data)


def test_draft_must_not_carry_a_verifier() -> None:
    data = example()
    data["verification"]["verified_by"] = "A. Researcher"
    assert "draft record must have null" in problems_of(data)


def test_correction_log_rules() -> None:
    data = example()
    data["correction_log"][0]["evidence"] = None
    assert "needs evidence" in problems_of(data)
    data = example()
    data["correction_log"][0]["found_by"] = "human_review"
    assert "no human on record" in problems_of(data)
    data = example()
    data["correction_log"][0].update(kind="undetermined", evidence=None)
    assert parse(data)
    data = example()
    data["correction_log"][0]["found_on"] = date(2026, 12, 19)
    assert "after logged_on" in problems_of(data)


def test_verify_record_is_human_only_and_never_sets_human_read_on() -> None:
    record = parse(example())
    for kind in (ActorKind.AI, ActorKind.AUTOMATED):
        with pytest.raises(HumanApprovalRequired):
            verify_record(record, Actor(kind, "x"), verified_on=date(2026, 12, 18), today=TODAY)
    # a human still cannot verify while no source has been read by a human
    with pytest.raises(RecordError, match="human_read_on"):
        verify_record(record, HUMAN, verified_on=date(2026, 12, 18), today=TODAY)
    read = parse(_with_human_reads(example()))
    verified = verify_record(read, HUMAN, verified_on=date(2026, 12, 18), today=TODAY)
    assert verified.verification.status == "verified"
    assert verified.verification.next_review_due == date(2027, 6, 16)
    assert record.verification.status == "draft"  # the original is untouched


def _with_human_reads(data: dict[str, Any]) -> dict[str, Any]:
    for source in data["policy_sources"]:
        if source["retrieval_status"] == "read_complete":
            source["human_read_on"] = date(2026, 12, 18)
    return data


# ------------------------------------------------------------------ staleness


@pytest.mark.parametrize(
    ("today", "expected"),
    [
        (date(2026, 12, 18), "verified"),
        (date(2027, 6, 15), "verified"),  # 179 days
        (date(2027, 6, 16), "verified"),  # exactly max_age_days (180): still fresh
        (date(2027, 6, 17), "stale"),  # 181 days
    ],
)
def test_staleness_boundary(today: date, expected: str) -> None:
    record = parse(make_verified(), today=date(2026, 12, 19))
    assert effective_status(record, today) == expected


def test_policy_change_after_verification_makes_the_record_stale() -> None:
    data = make_verified()
    data["correction_log"].append(
        {
            "logged_on": date(2026, 12, 19), "found_on": date(2026, 12, 19), "kind": "policy_change",
            "field": "disclosure_policy.safe_harbour", "was": "explicit", "now": "absent",
            "found_by": "human_review", "source_url": SRC, "evidence": "revision date changed",
        }
    )  # fmt: skip
    assert effective_status(parse(data), TODAY) == "stale"


def test_draft_is_never_fresh() -> None:
    assert effective_status(parse(example()), TODAY) == "draft"


def test_yaml_text_round_trip_of_the_example() -> None:
    again = load_yaml_text(EXAMPLE.read_text(encoding="utf-8"))
    assert parse(again) == parse(example())


def test_random_effective_never_exceeds_stated() -> None:
    rng = random.Random(7)
    kinds = ["explicit", "discretionary", "absent", "unknown"]
    for _ in range(200):
        n = rng.randint(1, 6)
        items = [mech(f"m{i}", rng.choice(kinds)) for i in range(n)]
        items = [
            m.model_copy(update={"depends_on": [f"m{j}" for j in range(i) if rng.random() < 0.4]})
            for i, m in enumerate(items)
        ]
        eff = effective_commitments(items)
        order = {"absent": 0, "unknown": 1, "discretionary": 2, "explicit": 3}
        for m in items:
            assert order[eff[m.id]] <= order[m.commitment]
            for dep in m.depends_on:
                assert order[eff[m.id]] <= order[eff[dep]]
