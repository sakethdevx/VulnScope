"""Deterministic evaluation harness: run a detector over benchmark cases and record how.

The harness never fetches code. A :class:`CodeProvider` supplies local directories for the
vulnerable and fixed versions of each case (cloning is a separate, guard-checked step), and a
detector is any callable ``(directory) -> list[Finding]``. Results carry everything needed to
reproduce them: tool versions, rule hash, benchmark version and config.
"""

from __future__ import annotations

import hashlib
import json
from collections.abc import Callable, Mapping, Sequence
from dataclasses import asdict, dataclass, field
from pathlib import Path
from typing import Protocol

from vulnscope.evaluation.benchmark import BenchmarkCase, benchmark_version
from vulnscope.evaluation.metrics import CaseOutcome, MetricSummary, summarise


@dataclass(frozen=True)
class Finding:
    file: str
    line: int
    score: float = 0.0  # higher ranks first
    rule: str = ""


Detector = Callable[[Path], Sequence[Finding]]


class CodeProvider(Protocol):
    def vulnerable(self, case: BenchmarkCase) -> Path: ...
    def fixed(self, case: BenchmarkCase) -> Path: ...


@dataclass(frozen=True)
class RunRecord:
    """Everything needed to reproduce and diff a run."""

    detector: str
    benchmark_version: str
    rule_hash: str
    tool_versions: Mapping[str, str]
    config: Mapping[str, str]
    split: str

    def to_json(self) -> str:
        return json.dumps(asdict(self), sort_keys=True, indent=2)


@dataclass(frozen=True)
class EvaluationResult:
    record: RunRecord
    outcomes: tuple[CaseOutcome, ...]
    summary: MetricSummary
    per_case: Mapping[str, str] = field(default_factory=dict)


def hash_rules(rule_text: str) -> str:
    return hashlib.sha256(rule_text.encode("utf-8")).hexdigest()


def _hits(case: BenchmarkCase, findings: Sequence[Finding], slack: int = 0) -> list[int]:
    """1-based ranks of findings that fall on the labelled lines (``slack`` lines either side)."""
    ranked = sorted(findings, key=lambda f: (-f.score, f.file, f.line))
    lo, hi = case.label.start_line - slack, case.label.end_line + slack
    return [
        rank for rank, f in enumerate(ranked, 1) if f.file == case.label.file and lo <= f.line <= hi
    ]


def _kloc(directory: Path) -> float:
    lines = 0
    for path in directory.rglob("*"):
        if path.is_file() and ".git" not in path.parts:
            try:
                lines += sum(1 for _ in path.open(encoding="utf-8", errors="ignore"))
            except OSError:
                continue
    return lines / 1000


def evaluate(
    cases: Sequence[BenchmarkCase],
    provider: CodeProvider,
    detector: Detector,
    *,
    name: str,
    rule_text: str,
    tool_versions: Mapping[str, str],
    config: Mapping[str, str] | None = None,
    slack_lines: int = 0,
) -> EvaluationResult:
    splits = {c.split for c in cases}
    if len(splits) > 1:
        raise ValueError("one evaluation must not mix dev and test cases")
    outcomes, per_case = [], {}
    for case in sorted(cases, key=lambda c: c.id):
        vulnerable_findings = list(detector(provider.vulnerable(case)))
        fixed_dir = provider.fixed(case)
        fixed_findings = list(detector(fixed_dir))
        ranks = _hits(case, vulnerable_findings, slack_lines)
        fixed_hit = bool(_hits(case, fixed_findings, slack_lines))
        outcomes.append(
            CaseOutcome(
                case.id,
                flagged_vulnerable=bool(ranks),
                flagged_fixed=fixed_hit,
                findings_on_fixed=len(fixed_findings),
                ranks_of_hits=tuple(ranks),
                fixed_kloc=_kloc(fixed_dir),
            )
        )
        per_case[case.id] = f"vulnerable_hit={bool(ranks)} fixed_hit={fixed_hit}"
    record = RunRecord(
        detector=name,
        benchmark_version=benchmark_version(cases),
        rule_hash=hash_rules(rule_text),
        tool_versions=dict(tool_versions),
        config=dict(config or {}),
        split=next(iter(splits), "none"),
    )
    return EvaluationResult(record, tuple(outcomes), summarise(outcomes), per_case)


def regex_baseline(patterns: Sequence[str]) -> tuple[Detector, str]:
    """The naive snippet/regex baseline: matches literal-ish regexes built from examples.

    Shows what invariant-based patterns must beat. Returns the detector and its rule text.
    """
    import re

    compiled = [re.compile(p) for p in patterns]

    def detect(directory: Path) -> list[Finding]:
        found: list[Finding] = []
        for path in sorted(directory.rglob("*")):
            if not path.is_file() or ".git" in path.parts:
                continue
            try:
                text = path.read_text(encoding="utf-8", errors="ignore")
            except OSError:
                continue
            rel = path.relative_to(directory).as_posix()
            for number, line in enumerate(text.splitlines(), 1):
                found += [
                    Finding(rel, number, 1.0, rx.pattern) for rx in compiled if rx.search(line)
                ]
        return found

    return detect, "\n".join(patterns)
