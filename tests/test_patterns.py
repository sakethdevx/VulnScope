"""Patterns: snippet-only patterns cannot exist, curation is human-only, dev-split only."""

from __future__ import annotations

import copy
from datetime import date
from pathlib import Path

import pytest
import yaml

from test_corpus import pair
from vulnscope.core.errors import HumanApprovalRequired, InvalidTransition, ManifestError
from vulnscope.patterns.library import load_pattern, load_patterns
from vulnscope.patterns.models import (
    Detector,
    Pattern,
    RootCause,
    detector_problems,
    dev_split_problems,
    pattern_problems,
    propose_root_causes,
    transition,
    usable_for_discovery,
)

ON = date(2026, 12, 19)
MECH = (
    "Untrusted input is joined onto a base directory and used for a file operation without "
    "resolving the result and checking containment, so '..' segments escape the directory."
)


def pattern_data(**kw) -> dict:
    base = {
        "id": "path-traversal-join", "title": "Path escapes its base directory",
        "cwes": ["CWE-22"], "mechanism": MECH,
        "invariant": "A resolved path must remain inside the base directory before any file operation.",
        "preconditions": ["attacker controls the file name", "the name is used on a server-side path"],
        "model": {"framing": "dataflow", "sources": ["request parameter"], "sinks": ["open()"],
                  "sanitisers": ["realpath plus prefix check"], "propagators": ["os.path.join"]},
        "missing_checks": [{"control": "containment check after resolution",
                            "recognise_when_present": "realpath(...) is compared with the base prefix"}],
        "variations": [{"framework": "flask", "sources": ["request.args"], "sinks": ["send_file"],
                        "sanitisers": ["safe_join"]}],
        "remediation": [{"rank": 1, "strategy": "resolve then check containment",
                         "tradeoffs": "small cost per call", "from_pairs": ["lib-a-001"]}],
        "counter_examples": [{"description": "name is chosen from a fixed allowlist",
                              "why_safe": "attacker cannot supply a separator"}],
        "examples": [{"pair_id": "lib-a-001", "note": "illustration only"}],
        "provenance": {"advisories": ["CVE-2030-0001"], "pairs": ["lib-a-001"], "derived_by": "A. Researcher",
                       "confidence": "medium", "limits_of_generalisation": "tested on one Python library"},
        "status": "draft", "reviewed_by": None, "reviewed_on": None,
    }  # fmt: skip
    return {**base, **kw}


def make(**kw) -> Pattern:
    return Pattern.model_validate(pattern_data(**kw))


def test_a_complete_draft_pattern_is_valid() -> None:
    assert pattern_problems(make()) == []


@pytest.mark.parametrize(
    "missing",
    ["mechanism", "invariant", "preconditions", "model", "missing_checks", "remediation",
     "counter_examples", "provenance", "cwes"],
)  # fmt: skip
def test_snippet_only_patterns_cannot_exist(missing: str) -> None:
    data = pattern_data()
    del data[missing]
    with pytest.raises(ValueError, match="validation error"):
        Pattern.model_validate(data)


@pytest.mark.parametrize(
    "empty", ["preconditions", "missing_checks", "remediation", "counter_examples", "cwes"]
)
def test_required_lists_may_not_be_empty(empty: str) -> None:
    with pytest.raises(ValueError, match="validation error"):
        Pattern.model_validate(pattern_data(**{empty: []}))


@pytest.mark.parametrize(
    ("changes", "fragment"),
    [
        ({"mechanism": "bad"}, "mechanism is too short"),
        ({"invariant": "ok"}, "invariant is too short"),
        ({"mechanism": "```python\nopen(base + name)\n```" + " x" * 30}, "snippet is not a pattern"),
        ({"invariant": "Never join user input to a path without a containment check."}, "positively"),
        ({"invariant": "Do not allow '..' to escape the base directory at all."}, "positively"),
        ({"provenance": {**pattern_data()["provenance"], "pairs": []}}, "at least one advisory and one"),
        ({"provenance": {**pattern_data()["provenance"], "advisories": []}}, "at least one advisory and one"),
        ({"remediation": [{"rank": 1, "strategy": "a", "tradeoffs": "b"}, {"rank": 1, "strategy": "c", "tradeoffs": "d"}]}, "ranks must be unique"),
        ({"status": "draft", "reviewed_by": "A. Researcher"}, "draft pattern must not carry"),
        ({"status": "curated"}, "needs reviewed_by"),
        ({"status": "curated", "reviewed_by": "claude", "reviewed_on": ON}, "automated actor"),
    ],
)  # fmt: skip
def test_pattern_rules(changes: dict, fragment: str) -> None:
    assert any(fragment in p for p in pattern_problems(make(**changes)))


def test_unknown_keys_and_bad_enums_are_rejected() -> None:
    for bad in ({"surprise": 1}, {"status": "approved"}, {"cwes": ["79"]}, {"id": "Bad Id"}):
        with pytest.raises(ValueError, match="validation error"):
            Pattern.model_validate(pattern_data(**bad))


# ------------------------------------------------------------------ curation


def test_only_a_human_can_curate_or_reject() -> None:
    draft = make()
    for who in ("claude", "ai-assistant", "bot", " "):
        with pytest.raises(HumanApprovalRequired):
            transition(draft, "curated", by=who, on=ON)
    curated = transition(draft, "curated", by="A. Researcher", on=ON)
    assert curated.status == "curated"
    assert (curated.reviewed_by, curated.reviewed_on) == ("A. Researcher", ON)
    assert usable_for_discovery(curated)
    assert draft.status == "draft"  # the original is untouched


def test_allowed_and_forbidden_transitions() -> None:
    draft = make()
    curated = transition(draft, "curated", by="A. Researcher", on=ON)
    rejected = transition(curated, "rejected", by="A. Researcher", on=ON)
    assert rejected.status == "rejected"
    assert rejected.reviewed_by == "A. Researcher"  # who rejected it stays on record
    assert not usable_for_discovery(rejected)
    for start, to in [(draft, "draft"), (curated, "draft"), (rejected, "curated"), (rejected, "draft"),
                      (draft, "published")]:  # fmt: skip
        with pytest.raises((InvalidTransition, KeyError)):
            transition(start, to, by="A. Researcher", on=ON)
    assert transition(draft, "rejected", by="A. Researcher", on=ON).status == "rejected"


def test_a_draft_is_never_used_for_discovery() -> None:
    assert not usable_for_discovery(make())


def test_an_invalid_pattern_cannot_be_curated() -> None:
    weak = make(mechanism="x" * 41, invariant="Never do the bad thing in any case whatsoever.")
    with pytest.raises(InvalidTransition, match="positively"):
        transition(weak, "curated", by="A. Researcher", on=ON)


# ------------------------------------------------------------------ dev split only


def test_patterns_may_cite_admitted_dev_pairs_only() -> None:
    dev = pair(id="lib-a-001", split="dev")
    assert dev_split_problems(make(), {"lib-a-001": dev}) == []
    test_pair = pair(id="lib-a-001", split="test")
    assert any("test split" in p for p in dev_split_problems(make(), {"lib-a-001": test_pair}))
    assert any("not in the corpus" in p for p in dev_split_problems(make(), {}))
    weak = pair(id="lib-a-001", split="dev", tier="C")
    assert any("not admitted" in p for p in dev_split_problems(make(), {"lib-a-001": weak}))


def test_every_cited_pair_is_checked_not_just_provenance() -> None:
    sneaky = make(
        counter_examples=[{"description": "d", "why_safe": "w", "pair_id": "sealed-1"}],
        remediation=[{"rank": 1, "strategy": "s", "tradeoffs": "t", "from_pairs": ["sealed-2"]}],
        examples=[{"pair_id": "sealed-3", "note": None}],
    )
    pairs = {
        "lib-a-001": pair(id="lib-a-001"),
        "sealed-1": pair(id="sealed-1", split="test"),
        "sealed-2": pair(id="sealed-2", split="test"),
        "sealed-3": pair(id="sealed-3", split="test"),
    }
    problems = dev_split_problems(sneaky, pairs)
    assert sum("test split" in p for p in problems) == 3


# ------------------------------------------------------------------ root causes and detectors


def test_heuristic_root_cause_proposals_are_unconfirmed() -> None:
    curated = transition(make(), "curated", by="A. Researcher", on=ON)
    other = make(id="xss-reflect", cwes=["CWE-79"])
    draft_same_cwe = make(id="path-draft")
    proposals = propose_root_causes(pair(), [other, curated, draft_same_cwe])
    assert [p.pattern_id for p in proposals] == ["path-traversal-join"]
    only = proposals[0]
    assert (only.proposed_by, only.confidence, only.is_confirmed()) == ("heuristic", "low", False)
    assert only.violated_invariant == curated.invariant
    confirmed = only.model_copy(update={"confirmed_by": "A. Researcher"})
    assert confirmed.is_confirmed()
    assert not only.model_copy(update={"confirmed_by": "claude"}).is_confirmed()
    assert RootCause.model_validate(only.model_dump()) == only


def test_detectors_are_separate_derived_artifacts_of_curated_patterns() -> None:
    detector = Detector(id="semgrep-path-join", pattern_id="path-traversal-join", kind="semgrep",
                        implements="flags join() without a containment check", rule_ref="rules/p.yml")  # fmt: skip
    draft = make()
    curated = transition(draft, "curated", by="A. Researcher", on=ON)
    assert detector_problems(detector, {draft.id: draft})[0].endswith("not curated")
    assert detector_problems(detector, {curated.id: curated}) == []
    assert "does not exist" in detector_problems(detector, {})[0]
    assert "evaluation" not in detector.model_dump(exclude_none=True)
    with pytest.raises(ValueError, match="validation error"):
        Detector(id="d", pattern_id="p", kind="magic", implements="x", rule_ref="y")


# ------------------------------------------------------------------ library loading


def test_library_loading(tmp_path: Path) -> None:
    assert load_patterns(tmp_path / "none") == []
    path = tmp_path / "path-traversal-join.pattern.yaml"
    path.write_text(yaml.safe_dump(pattern_data(), sort_keys=False))
    assert load_pattern(path).id == "path-traversal-join"
    wrong = tmp_path / "other-name.pattern.yaml"
    wrong.write_text(yaml.safe_dump(pattern_data(), sort_keys=False))
    with pytest.raises(ManifestError, match="file name must be"):
        load_pattern(wrong)
    bad = tmp_path / "x.pattern.yaml"
    bad.write_text("id: x\n")
    with pytest.raises(ManifestError, match="invalid pattern"):
        load_pattern(bad)
    weak = tmp_path / "weak.pattern.yaml"
    weak.write_text(
        yaml.safe_dump(
            pattern_data(id="weak", invariant="Never. Just never do it ever."), sort_keys=False
        )
    )
    with pytest.raises(ManifestError, match="positively"):
        load_pattern(weak)


def test_the_repository_ships_no_invented_patterns() -> None:
    assert load_patterns(Path(__file__).resolve().parents[1] / "patterns" / "library") == []


def test_pattern_round_trips() -> None:
    p = make()
    assert Pattern.model_validate(copy.deepcopy(p.model_dump())) == p
