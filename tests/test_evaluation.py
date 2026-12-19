"""Evaluation framework: metrics, the sealed split gate, harness determinism, transfer."""

from __future__ import annotations

from pathlib import Path

import pytest

from test_corpus import pair
from vulnscope.core.audit import AuditLog
from vulnscope.core.errors import HumanApprovalRequired
from vulnscope.evaluation.benchmark import BenchmarkCase, benchmark_version, cases_from_pairs
from vulnscope.evaluation.harness import Finding, evaluate, regex_baseline
from vulnscope.evaluation.metrics import (
    CaseOutcome,
    Confusion,
    Proportion,
    analyst_effort,
    f1,
    false_positive_rate,
    findings_per_kloc,
    paired_accuracy,
    precision,
    recall,
    summarise,
    top_k_hit_rate,
)
from vulnscope.evaluation.transfer import by_cwe, eligible_transfer_cases, transfer_rate

# ------------------------------------------------------------------ metrics on synthetic matrices


def test_basic_metrics_on_a_known_matrix() -> None:
    c = Confusion(tp=8, fp=2, fn=2, tn=8)
    assert precision(c).value == 0.8
    assert recall(c).value == 0.8
    assert false_positive_rate(c).value == 0.2
    assert f1(c) == pytest.approx(0.8)
    lo, hi = precision(c).interval
    assert lo < 0.8 < hi


@pytest.mark.parametrize(
    "c",
    [Confusion(0, 0, 0, 0), Confusion(0, 0, 5, 5), Confusion(0, 5, 0, 5), Confusion(5, 0, 0, 0)],
)
def test_zero_denominators_are_undefined_not_zero_or_an_error(c: Confusion) -> None:
    for proportion in (precision(c), recall(c), false_positive_rate(c)):
        assert proportion.value is None or 0 <= proportion.value <= 1
    assert Proportion(0, 0).value is None
    assert Proportion(0, 0).interval == (0.0, 1.0)


def test_f1_edge_cases() -> None:
    assert f1(Confusion(0, 0, 0, 0)) is None
    assert f1(Confusion(0, 3, 3, 0)) is None  # precision and recall both 0
    assert f1(Confusion(4, 0, 0, 0)) == 1.0


def test_negative_counts_are_rejected() -> None:
    with pytest.raises(ValueError, match="negative"):
        Confusion(-1, 0, 0, 0)


def outcome(case_id="c", v=True, f=False, ranks=(1,), fixed_findings=0, kloc=1.0) -> CaseOutcome:
    return CaseOutcome(case_id, v, f, fixed_findings, tuple(ranks), kloc)


def test_paired_accuracy_needs_flag_and_quiet() -> None:
    outcomes = [outcome("a", True, False), outcome("b", True, True), outcome("c", False, False),
                outcome("d", True, False)]  # fmt: skip
    assert paired_accuracy(outcomes).value == 0.5
    assert paired_accuracy([]).value is None


def test_top_k_hit_rate() -> None:
    outcomes = [outcome("a", ranks=(1,)), outcome("b", ranks=(3,)), outcome("c", ranks=(7,)),
                outcome("d", v=False, ranks=())]  # fmt: skip
    assert top_k_hit_rate(outcomes, 1).value == 0.25
    assert top_k_hit_rate(outcomes, 5).value == 0.5
    assert top_k_hit_rate(outcomes, 10).value == 0.75
    with pytest.raises(ValueError, match="at least 1"):
        top_k_hit_rate(outcomes, 0)


def test_findings_per_kloc_and_analyst_effort() -> None:
    assert (
        findings_per_kloc(
            [outcome(fixed_findings=3, kloc=1.5), outcome(fixed_findings=0, kloc=0.5)]
        )
        == 1.5
    )
    assert findings_per_kloc([outcome(kloc=0.0)]) is None
    assert analyst_effort(10, 4) == 2.5
    assert analyst_effort(10, 0) is None
    with pytest.raises(ValueError, match="true_positives"):
        analyst_effort(3, 4)


def test_summary_combines_everything() -> None:
    outcomes = [outcome("a", True, False, (1,), 0, 1.0), outcome("b", True, True, (2,), 2, 1.0),
                outcome("c", False, False, (), 0, 2.0)]  # fmt: skip
    s = summarise(outcomes)
    assert s.n_cases == 3
    assert (s.confusion.tp, s.confusion.fp, s.confusion.fn, s.confusion.tn) == (2, 1, 1, 2)
    assert s.paired_accuracy.value == pytest.approx(1 / 3)
    assert s.findings_per_kloc == 0.5
    assert s.analyst_effort == pytest.approx(4 / 2)  # 2 hits + 2 findings on fixed code, 2 TP
    assert summarise([]).precision.value is None


# ------------------------------------------------------------------ benchmark and the sealed split


def make_pairs():
    return [
        pair(id="d1", repository="https://github.com/o/a", advisory_id="CVE-1", split="dev", fixed_commit="1" * 40),
        pair(id="d2", repository="https://github.com/o/b", advisory_id="CVE-2", split="dev", fixed_commit="2" * 40),
        pair(id="t1", repository="https://github.com/o/c", advisory_id="CVE-3", split="test", fixed_commit="3" * 40),
        pair(id="weak", repository="https://github.com/o/d", advisory_id="CVE-4", split="dev", tier="C", fixed_commit="4" * 40),
    ]  # fmt: skip


def test_dev_cases_exclude_inadmissible_pairs(tmp_path: Path) -> None:
    audit = AuditLog(tmp_path / "a.jsonl")
    cases = cases_from_pairs(make_pairs(), "dev", purpose="iterate", audit=audit, actor="me")
    assert [c.id for c in cases] == ["d1", "d2"]
    assert audit.read_all() == []  # dev use is not special


def test_the_sealed_test_split_cannot_be_used_for_iteration(tmp_path: Path) -> None:
    audit = AuditLog(tmp_path / "a.jsonl")
    with pytest.raises(HumanApprovalRequired, match="sealed"):
        cases_from_pairs(make_pairs(), "test", purpose="iterate", audit=audit, actor="me")
    assert audit.read_all() == []


def test_a_reported_test_evaluation_is_audited(tmp_path: Path) -> None:
    audit = AuditLog(tmp_path / "a.jsonl")
    cases = cases_from_pairs(
        make_pairs(), "test", purpose="report", audit=audit, actor="researcher"
    )
    assert [c.id for c in cases] == ["t1"]
    event = audit.read_all()[0]
    assert (event.action, event.actor) == ("benchmark:test-split", "researcher")
    with pytest.raises(ValueError, match="split"):
        cases_from_pairs(make_pairs(), "validation", purpose="report", audit=audit, actor="x")


def test_benchmark_version_is_content_derived(tmp_path: Path) -> None:
    audit = AuditLog(tmp_path / "a.jsonl")
    cases = cases_from_pairs(make_pairs(), "dev", purpose="iterate", audit=audit, actor="me")
    version = benchmark_version(cases)
    assert version == benchmark_version(list(reversed(cases)))
    assert version.startswith("bench-")
    changed = [cases[0], BenchmarkCase(**{**cases[1].__dict__, "fixed_commit": "9" * 40})]
    assert benchmark_version(changed) != version


# ------------------------------------------------------------------ harness on seeded fixtures


class Dirs:
    def __init__(self, root: Path) -> None:
        self.root = root

    def vulnerable(self, case: BenchmarkCase) -> Path:
        return self.root / case.id / "vulnerable"

    def fixed(self, case: BenchmarkCase) -> Path:
        return self.root / case.id / "fixed"


@pytest.fixture
def seeded(tmp_path: Path):
    """Two cases: one the regex finds and the fix silences; one the regex over-fires on."""
    for case_id, vuln, fixed in [
        ("d1", "x = 1\nopen(base + name)\ny = 2\n", "x = 1\nopen(safe(base, name))\ny = 2\n"),
        ("d2", "a = 1\nopen(base + name)\n", "a = 1\nopen(base + name)\n"),  # unfixed in 'fixed'
    ]:
        for side, text in (("vulnerable", vuln), ("fixed", fixed)):
            d = tmp_path / "code" / case_id / side
            d.mkdir(parents=True)
            (d / "lib.py").write_text(text)
    audit = AuditLog(tmp_path / "a.jsonl")
    cases = [
        BenchmarkCase(**{**c.__dict__, "label": c.label.model_copy(update={"file": "lib.py", "start_line": 2, "end_line": 2})})
        for c in cases_from_pairs(make_pairs(), "dev", purpose="iterate", audit=audit, actor="me")
    ]  # fmt: skip
    return cases, Dirs(tmp_path / "code")


def test_harness_measures_a_regex_baseline(seeded) -> None:
    cases, provider = seeded
    detector, rules = regex_baseline([r"open\(base \+ name\)"])
    result = evaluate(cases, provider, detector, name="regex-baseline", rule_text=rules,
                      tool_versions={"python": "3"}, config={"slack": "0"})  # fmt: skip
    s = result.summary
    assert (s.confusion.tp, s.confusion.fn) == (2, 0)  # both vulnerable versions flagged
    assert (s.confusion.fp, s.confusion.tn) == (1, 1)  # d2's fixed version still flagged
    assert s.paired_accuracy.value == 0.5
    assert result.per_case["d1"] == "vulnerable_hit=True fixed_hit=False"
    assert s.top_1.value == 1.0
    assert s.findings_per_kloc is not None


def test_harness_runs_are_deterministic_and_reproducible(seeded) -> None:
    cases, provider = seeded
    detector, rules = regex_baseline([r"open\("])
    kwargs = dict(name="r", rule_text=rules, tool_versions={"python": "3"})
    first = evaluate(cases, provider, detector, **kwargs)
    second = evaluate(list(reversed(cases)), provider, detector, **kwargs)
    assert first.outcomes == second.outcomes
    assert first.record == second.record
    assert first.record.to_json() == second.record.to_json()
    assert len(first.record.rule_hash) == 64
    other_rules = evaluate(
        cases, provider, regex_baseline([r"x"])[0], name="r", rule_text="x", tool_versions={}
    )
    assert other_rules.record.rule_hash != first.record.rule_hash


def test_one_evaluation_cannot_mix_splits(seeded, tmp_path: Path) -> None:
    cases, provider = seeded
    mixed = [cases[0], BenchmarkCase(**{**cases[1].__dict__, "split": "test"})]
    with pytest.raises(ValueError, match="mix"):
        evaluate(mixed, provider, lambda d: [], name="n", rule_text="", tool_versions={})


def test_detector_with_a_wrong_file_scores_no_hit(seeded) -> None:
    cases, provider = seeded
    result = evaluate(cases, provider, lambda d: [Finding("other.py", 2, 1.0)], name="n",
                      rule_text="", tool_versions={})  # fmt: skip
    assert result.summary.confusion.tp == 0
    assert result.summary.recall.value == 0.0


def test_slack_lines_widen_the_label(seeded) -> None:
    cases, provider = seeded
    off_by_one = lambda d: [Finding("lib.py", 3, 1.0)]  # noqa: E731
    strict = evaluate(cases, provider, off_by_one, name="n", rule_text="", tool_versions={})
    lenient = evaluate(
        cases, provider, off_by_one, name="n", rule_text="", tool_versions={}, slack_lines=1
    )
    assert (strict.summary.confusion.tp, lenient.summary.confusion.tp) == (0, 2)


# ------------------------------------------------------------------ cross-repository transfer


def case(
    case_id: str, repo: str, advisory: str, fixed: str, cwe: str = "CWE-22", split: str = "dev"
):
    base = make_pairs()[0]
    return BenchmarkCase(case_id, f"https://github.com/o/{repo}", advisory, cwe, "a" * 40, fixed,
                         base.label, split, "A")  # fmt: skip


def test_transfer_excludes_same_repo_advisory_and_fix() -> None:
    source = [case("s1", "a", "CVE-1", "1" * 40, split="dev")]
    target = [
        case("same-repo", "a", "CVE-9", "9" * 40, split="test"),
        case("same-advisory", "z", "CVE-1", "8" * 40, split="test"),
        case("same-fix", "y", "CVE-7", "1" * 40, split="test"),
        case("ok-1", "b", "CVE-2", "2" * 40, split="test"),
        case("ok-2", "c", "CVE-3", "3" * 40, split="test"),
    ]
    assert [c.id for c in eligible_transfer_cases(source, target)] == ["ok-1", "ok-2"]


def test_transfer_rate_counts_only_same_cwe_eligible_cases() -> None:
    source = [case("s1", "a", "CVE-1", "1" * 40)]
    target = [
        case("t1", "b", "CVE-2", "2" * 40, split="test"),
        case("t2", "c", "CVE-3", "3" * 40, split="test"),
        case("t3", "d", "CVE-4", "4" * 40, cwe="CWE-79", split="test"),
        case("t4", "a", "CVE-5", "5" * 40, split="test"),  # same repository: excluded
    ]
    result = transfer_rate("path-traversal", "CWE-22", source, target, ["t1", "t3", "t4"])
    assert result.eligible == 2
    assert (result.detected.successes, result.detected.total) == (1, 2)
    assert result.detected.interval[0] < 0.5 < result.detected.interval[1]
    pooled = by_cwe([result, transfer_rate("other", "CWE-79", source, target, ["t3"])])
    assert pooled["CWE-22"].total == 2 and pooled["CWE-79"].successes == 1
    empty = transfer_rate("p", "CWE-22", source, [], [])
    assert empty.detected.value is None
