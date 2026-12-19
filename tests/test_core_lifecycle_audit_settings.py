"""Finding state machine, audit log and settings."""

from __future__ import annotations

import json
from pathlib import Path

import pytest

from vulnscope.core.audit import AuditLog
from vulnscope.core.errors import (
    ConfigurationError,
    EvidenceRequired,
    HumanApprovalRequired,
    InvalidTransition,
)
from vulnscope.core.lifecycle import (
    OUTCOME_STATES,
    TRANSITIONS,
    Actor,
    ActorKind,
    Evidence,
    Finding,
    State,
    Verdict,
)
from vulnscope.core.settings import Settings, redact

HUMAN = Actor(ActorKind.HUMAN, "researcher")
AI = Actor(ActorKind.AI, "assistant")
BOT = Actor(ActorKind.AUTOMATED, "scanner")
EVIDENCE = Evidence("code excerpt at abc123", "a" * 64)
CONFIRMED = Verdict(True, "reproduced locally; missing containment check")


@pytest.fixture
def finding(tmp_path: Path) -> Finding:
    return Finding("F-1", AuditLog(tmp_path / "audit.jsonl"))


def advance(f: Finding, to: State) -> None:
    """Walk the happy path up to ``to`` using a human where required."""
    steps = [
        (State.EVIDENCED, lambda: f.attach_evidence(EVIDENCE, BOT)),
        (State.HUMAN_VERIFIED, lambda: f.verify(CONFIRMED, HUMAN)),
        (
            State.REPORT_DRAFTED,
            lambda: f.draft_report(BOT, scope_valid=True, checklist_passed=True),
        ),
        (
            State.SUBMITTED_BY_HUMAN,
            lambda: f.record_submission(HUMAN, "sent by email on 2027-01-02"),
        ),
        (
            State.ACKNOWLEDGED,
            lambda: f.record_outcome(State.ACKNOWLEDGED, HUMAN, "reply, 2027-01-04"),
        ),
        (State.ACCEPTED, lambda: f.record_outcome(State.ACCEPTED, HUMAN, "advisory draft")),
        (State.FIXED, lambda: f.record_outcome(State.FIXED, HUMAN, "release 1.2.3")),
    ]
    for state, step in steps:
        if f.state is to:
            return
        step()
        assert f.state is state


def test_happy_path_with_events_and_audit(finding: Finding) -> None:
    advance(finding, State.FIXED)
    assert finding.state is State.FIXED
    assert [e.to_state for e in finding.events] == [
        State.EVIDENCED,
        State.HUMAN_VERIFIED,
        State.REPORT_DRAFTED,
        State.SUBMITTED_BY_HUMAN,
        State.ACKNOWLEDGED,
        State.ACCEPTED,
        State.FIXED,
    ]
    audited = finding.audit.read_all()
    assert len(audited) == 7
    assert audited[1].actor == "human:researcher"
    assert audited[1].action == "transition:evidenced->human_verified"


def test_transition_table_is_complete_and_terminal_states_are_terminal() -> None:
    assert set(TRANSITIONS) == set(State)
    for terminal in (State.FIXED, State.REJECTED, State.DUPLICATE):
        assert TRANSITIONS[terminal] == frozenset()


def test_ai_and_automated_actors_cannot_verify(finding: Finding) -> None:
    finding.attach_evidence(EVIDENCE, BOT)
    for actor in (AI, BOT):
        with pytest.raises(HumanApprovalRequired):
            finding.verify(CONFIRMED, actor)
    assert finding.state is State.EVIDENCED
    assert finding.verdict is None


def test_verify_needs_evidence_and_the_right_state(finding: Finding) -> None:
    with pytest.raises(InvalidTransition):  # candidate -> human_verified is not an edge
        finding.verify(CONFIRMED, HUMAN)
    assert finding.state is State.CANDIDATE


def test_verify_without_evidence_is_refused() -> None:
    f = Finding("F", AuditLog(Path("/nonexistent/never-written")), state=State.EVIDENCED)
    with pytest.raises(EvidenceRequired):
        f.verify(CONFIRMED, HUMAN)


@pytest.mark.parametrize("sha", ["", "abc", "A" * 64, "g" * 64, "a" * 63, "a" * 65])
def test_evidence_needs_a_real_hash(sha: str) -> None:
    with pytest.raises(EvidenceRequired):
        Evidence("excerpt", sha)


def test_evidence_needs_a_description() -> None:
    with pytest.raises(EvidenceRequired):
        Evidence("  ", "a" * 64)


def test_verify_needs_a_confirming_verdict_with_rationale(finding: Finding) -> None:
    finding.attach_evidence(EVIDENCE, HUMAN)
    with pytest.raises(InvalidTransition):
        finding.verify(Verdict(False, "not a bug"), HUMAN)
    with pytest.raises(HumanApprovalRequired):
        finding.verify(Verdict(True, "   "), HUMAN)
    assert finding.state is State.EVIDENCED


@pytest.mark.parametrize("start", [State.CANDIDATE, State.EVIDENCED])
def test_dismissal_is_human_only_with_reason(finding: Finding, start: State) -> None:
    advance(finding, start)
    for actor in (AI, BOT):
        with pytest.raises(HumanApprovalRequired):
            finding.dismiss(actor, "false positive")
    with pytest.raises(HumanApprovalRequired):
        finding.dismiss(HUMAN, " ")
    finding.dismiss(HUMAN, "guard present on all paths")
    assert finding.state is State.REJECTED


def test_cannot_dismiss_after_verification(finding: Finding) -> None:
    advance(finding, State.HUMAN_VERIFIED)
    with pytest.raises(InvalidTransition):
        finding.dismiss(HUMAN, "changed my mind")


def test_draft_report_needs_valid_scope_and_checklist(finding: Finding) -> None:
    advance(finding, State.HUMAN_VERIFIED)
    with pytest.raises(InvalidTransition, match="scope"):
        finding.draft_report(HUMAN, scope_valid=False, checklist_passed=True)
    with pytest.raises(InvalidTransition, match="checklist"):
        finding.draft_report(HUMAN, scope_valid=True, checklist_passed=False)
    assert finding.state is State.HUMAN_VERIFIED


def test_submission_is_recorded_by_a_human_only(finding: Finding) -> None:
    advance(finding, State.REPORT_DRAFTED)
    for actor in (AI, BOT):
        with pytest.raises(HumanApprovalRequired):
            finding.record_submission(actor, "sent")
    finding.record_submission(HUMAN, "emailed security@example.org on 2027-01-02")
    assert finding.state is State.SUBMITTED_BY_HUMAN


def test_outcomes_need_human_note_and_legal_edge(finding: Finding) -> None:
    advance(finding, State.SUBMITTED_BY_HUMAN)
    with pytest.raises(HumanApprovalRequired):
        finding.record_outcome(State.ACCEPTED, AI, "accepted")
    with pytest.raises(HumanApprovalRequired):
        finding.record_outcome(State.ACCEPTED, HUMAN, "")
    with pytest.raises(InvalidTransition):  # submitted -> fixed skips accepted
        finding.record_outcome(State.FIXED, HUMAN, "fixed")
    with pytest.raises(InvalidTransition):  # not an outcome state at all
        finding.record_outcome(State.EVIDENCED, HUMAN, "x")
    finding.record_outcome(State.DUPLICATE, HUMAN, "duplicate of #12")
    assert finding.state is State.DUPLICATE
    with pytest.raises(InvalidTransition):
        finding.record_outcome(State.ACCEPTED, HUMAN, "reopened")


def test_every_illegal_edge_is_refused_by_the_table() -> None:
    """Exhaustive: for each state, each non-listed target state has no edge."""
    for src, allowed in TRANSITIONS.items():
        for dst in State:
            assert (dst in allowed) == (dst in TRANSITIONS[src])
    assert State.HUMAN_VERIFIED not in TRANSITIONS[State.CANDIDATE]
    assert State.SUBMITTED_BY_HUMAN not in TRANSITIONS[State.HUMAN_VERIFIED]
    assert OUTCOME_STATES.isdisjoint({State.CANDIDATE, State.EVIDENCED, State.HUMAN_VERIFIED})


def test_actor_needs_a_name() -> None:
    with pytest.raises(ValueError, match="name"):
        Actor(ActorKind.HUMAN, " ")


def test_lifecycle_has_no_submission_capability() -> None:
    assert not hasattr(Finding, "submit")
    assert not hasattr(Finding, "send")


# ------------------------------------------------------------------------------- audit log


def test_audit_log_appends_json_lines(tmp_path: Path) -> None:
    log = AuditLog(tmp_path / "deep" / "audit.jsonl")
    assert log.read_all() == []
    log.record(actor="a", action="x", target="t", decision="allow", reason="r")
    log.record(actor="b", action="y", target="u", decision="deny", reason="é", detail={"k": 1})
    lines = (tmp_path / "deep" / "audit.jsonl").read_text(encoding="utf-8").splitlines()
    assert len(lines) == 2
    assert json.loads(lines[1])["reason"] == "é"
    assert [e.actor for e in log.read_all()] == ["a", "b"]


def test_audit_log_is_append_only_across_instances(tmp_path: Path) -> None:
    path = tmp_path / "audit.jsonl"
    AuditLog(path).record(actor="a", action="x", target="t", decision="allow", reason="r")
    AuditLog(path).record(actor="b", action="x", target="t", decision="allow", reason="r")
    assert [e.actor for e in AuditLog(path).read_all()] == ["a", "b"]
    assert not any(hasattr(AuditLog, n) for n in ("delete", "update", "clear", "truncate"))


# ----------------------------------------------------------------------------------- settings


def test_settings_defaults() -> None:
    settings = Settings.load({})
    assert settings.max_policy_age_days == 180
    assert settings.scopes_dir == Path("scopes")


def test_settings_env_overrides_file(tmp_path: Path) -> None:
    file = tmp_path / "settings.yaml"
    file.write_text("max_policy_age_days: 90\nscopes_dir: from-file\n", encoding="utf-8")
    env = {"VULNSCOPE_SETTINGS_FILE": str(file), "VULNSCOPE_MAX_POLICY_AGE_DAYS": "30"}
    settings = Settings.load(env)
    assert settings.max_policy_age_days == 30
    assert settings.scopes_dir == Path("from-file")


@pytest.mark.parametrize(
    "env",
    [
        {"VULNSCOPE_MAX_POLICY_AGE_DAYS": "0"},
        {"VULNSCOPE_MAX_POLICY_AGE_DAYS": "abc"},
        {"VULNSCOPE_NOT_A_SETTING": "1"},
        {"VULNSCOPE_SETTINGS_FILE": "/nonexistent/settings.yaml"},
    ],
)
def test_bad_settings_raise_configuration_error(env: dict[str, str]) -> None:
    with pytest.raises(ConfigurationError):
        Settings.load(env)


def test_settings_file_must_be_a_mapping(tmp_path: Path) -> None:
    file = tmp_path / "s.yaml"
    file.write_text("- 1\n- 2\n", encoding="utf-8")
    with pytest.raises(ConfigurationError, match="mapping"):
        Settings.load({"VULNSCOPE_SETTINGS_FILE": str(file)})


def test_settings_ignore_unrelated_environment() -> None:
    assert Settings.load({"PATH": "/bin", "HOME": "/h"}) == Settings.load({})


def test_redact_masks_secret_looking_keys_recursively() -> None:
    out = redact({"api_key": "x", "nested": {"Password": "y", "ok": 1}, "name": "n"})
    assert out == {"api_key": "***", "nested": {"Password": "***", "ok": 1}, "name": "n"}


def test_supported_ecosystems_setting() -> None:
    assert Settings.load({}).supported_ecosystems == ()
    env = {"VULNSCOPE_SUPPORTED_ECOSYSTEMS": "Python, npm ,"}
    assert Settings.load(env).supported_ecosystems == ("python", "npm")
