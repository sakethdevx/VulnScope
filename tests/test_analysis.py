"""Analyser adapters. Fixtures follow each tool's documented JSON output format; they are
hand-written, not captured from a run, and no analyser is executed by these tests."""

from __future__ import annotations

import json
from pathlib import Path

import pytest

from test_core_guard import Clock, make_guard
from test_core_manifest import whitebox
from vulnscope.analysis.adapters import (
    ANALYSERS,
    ParseError,
    parse_gitleaks,
    parse_osv_scanner,
    parse_semgrep,
    parse_trivy,
)
from vulnscope.analysis.runner import AnalysisRunner
from vulnscope.core.errors import FetchError, ScopeViolation
from vulnscope.core.manifest import parse_manifest

REPO = "https://github.com/example/lib-a"
LEAKED = "AKIA-FAKE-LEAKED-VALUE-0000"

SEMGREP = {
    "results": [
        {
            "check_id": "python.lang.path-traversal", "path": "lib/files.py",
            "start": {"line": 12, "col": 1}, "end": {"line": 14, "col": 9},
            "extra": {"message": "User input reaches open()", "severity": "ERROR",
                      "metadata": {"cwe": ["CWE-22: Improper Limitation of a Pathname"]}},
        }
    ],
    "errors": [{"message": "could not parse vendor/x.py"}],
}  # fmt: skip
OSV = {
    "results": [
        {"source": {"path": "requirements.txt", "type": "lockfile"},
         "packages": [{"package": {"name": "dep", "version": "1.0", "ecosystem": "PyPI"},
                       "vulnerabilities": [{"id": "GHSA-aaaa-bbbb-cccc", "summary": "Bad thing",
                                            "database_specific": {"cwe_ids": ["CWE-79"]}}]}]}
    ]
}  # fmt: skip
GITLEAKS = [
    {"RuleID": "aws-access-key", "Description": "AWS Access Key", "File": "cfg/.env",
     "StartLine": 3, "EndLine": 3, "Secret": LEAKED, "Match": f"key = {LEAKED}"}
]  # fmt: skip
TRIVY = {
    "Results": [
        {"Target": "requirements.txt",
         "Vulnerabilities": [{"VulnerabilityID": "CVE-2030-1", "PkgName": "dep", "InstalledVersion": "1.0",
                              "Severity": "HIGH", "Title": "Bad", "CweIDs": ["CWE-22"]}]},
        {"Target": "cfg/.env",
         "Secrets": [{"RuleID": "aws", "Title": "AWS key", "Severity": "CRITICAL",
                      "StartLine": 3, "EndLine": 3, "Match": f"key = {LEAKED}"}]},
    ]
}  # fmt: skip


def test_semgrep_parsing() -> None:
    findings, problems = parse_semgrep(json.dumps(SEMGREP))
    f = findings[0]
    assert (f.tool, f.rule_id, f.severity, f.file, f.start_line, f.end_line) == (
        "semgrep", "python.lang.path-traversal", "error", "lib/files.py", 12, 14,
    )  # fmt: skip
    assert f.cwes == ("CWE-22",)
    assert problems == ["could not parse vendor/x.py"]


def test_osv_scanner_parsing() -> None:
    findings, _ = parse_osv_scanner(json.dumps(OSV))
    assert findings[0].rule_id == "GHSA-aaaa-bbbb-cccc"
    assert findings[0].message == "dep 1.0: Bad thing"
    assert findings[0].cwes == ("CWE-79",)
    assert dict(findings[0].extra) == {"ecosystem": "PyPI"}


def test_gitleaks_never_keeps_the_secret() -> None:
    findings, _ = parse_gitleaks(json.dumps(GITLEAKS))
    assert findings[0].rule_id == "aws-access-key"
    assert LEAKED not in repr(findings)


def test_trivy_parsing_drops_secret_matches() -> None:
    findings, _ = parse_trivy(json.dumps(TRIVY))
    assert [(f.rule_id, f.file) for f in findings] == [
        ("CVE-2030-1", "requirements.txt"),
        ("aws", "cfg/.env"),
    ]
    assert findings[0].cwes == ("CWE-22",)
    assert LEAKED not in repr(findings)


@pytest.mark.parametrize("parse", [parse_semgrep, parse_osv_scanner, parse_gitleaks, parse_trivy])
def test_malformed_output_is_a_parse_error(parse) -> None:
    for bad in ("not json", "42", '"text"'):
        with pytest.raises(ParseError):
            parse(bad)


@pytest.mark.parametrize(
    ("parse", "empty"),
    [(parse_semgrep, "{}"), (parse_osv_scanner, "{}"), (parse_gitleaks, "[]"), (parse_trivy, "{}")],
)
def test_empty_documents_mean_no_findings(parse, empty: str) -> None:
    assert parse(empty) == ([], [])


def test_odd_shapes_are_tolerated() -> None:
    findings, _ = parse_semgrep(json.dumps({"results": [{"check_id": "x", "path": "p"}, 5, None]}))
    assert [f.start_line for f in findings] == [1]
    assert parse_semgrep(json.dumps({"results": "oops", "errors": 3})) == ([], [])
    assert parse_osv_scanner(json.dumps({"results": [1, {"packages": "x"}]})) == ([], [])
    assert parse_trivy(json.dumps({"Results": [None, {"Vulnerabilities": [3]}]})) == ([], [])
    assert parse_gitleaks(json.dumps([1, "x", {"RuleID": "r"}]))[0][0].rule_id == "r"


# ------------------------------------------------------------------ runner


class FakeExec:
    def __init__(self, outputs: dict[str, tuple[int, str]]) -> None:
        self.outputs, self.calls = outputs, []

    def __call__(self, argv, cwd):
        self.calls.append(list(argv))
        key = "version" if any(a in {"--version", "version"} for a in argv) else argv[0]
        return self.outputs.get(key, (0, ""))


def guard_for(tmp_path: Path, repos=(REPO,)):
    return make_guard(
        tmp_path, parse_manifest(whitebox(scope={"repositories": list(repos)})), clock=Clock()
    )


def test_runner_requires_authorisation_and_never_executes_otherwise(tmp_path: Path) -> None:
    execute = FakeExec({})
    runner = AnalysisRunner(guard_for(tmp_path), execute=execute)
    with pytest.raises(ScopeViolation):
        runner.run("semgrep", "https://github.com/other/thing", tmp_path, ruleset="rules.yml")
    assert execute.calls == []
    empty = AnalysisRunner(make_guard(tmp_path), execute=execute)
    with pytest.raises(ScopeViolation):
        empty.run("trivy", REPO, tmp_path)
    assert execute.calls == []


def test_guard_is_a_required_argument() -> None:
    with pytest.raises(TypeError):
        AnalysisRunner()  # type: ignore[call-arg]


def test_runner_runs_parses_and_audits(tmp_path: Path) -> None:
    execute = FakeExec({"semgrep": (1, json.dumps(SEMGREP)), "version": (0, "1.99.0\n")})
    runner = AnalysisRunner(guard_for(tmp_path), execute=execute)
    result = runner.run("semgrep", REPO, tmp_path, ruleset="rules.yml")
    assert result.tool_version == "1.99.0"
    assert len(result.findings) == 1
    scan = next(c for c in execute.calls if c[0] == "semgrep" and "scan" in c)
    assert scan[-2:] == ["--", str(tmp_path)]
    assert "--metrics=off" in scan and "auto" not in scan
    from vulnscope.core.audit import AuditLog

    events = AuditLog(tmp_path / "audit.jsonl").read_all()
    assert events[0].action == "analyse:semgrep"
    assert events[0].decision == "allow"


def test_semgrep_needs_an_explicit_ruleset(tmp_path: Path) -> None:
    runner = AnalysisRunner(guard_for(tmp_path), execute=FakeExec({}))
    with pytest.raises(ValueError, match="explicit ruleset"):
        runner.run("semgrep", REPO, tmp_path)


def test_bad_exit_codes_and_garbled_output_are_fetch_errors(tmp_path: Path) -> None:
    runner = AnalysisRunner(guard_for(tmp_path), execute=FakeExec({"trivy": (2, "{}")}))
    with pytest.raises(FetchError, match="exited with 2"):
        runner.run("trivy", REPO, tmp_path)
    runner = AnalysisRunner(guard_for(tmp_path), execute=FakeExec({"trivy": (0, "garbage")}))
    with pytest.raises(FetchError, match="not valid JSON"):
        runner.run("trivy", REPO, tmp_path)
    with pytest.raises(FetchError, match="not a directory"):
        AnalysisRunner(guard_for(tmp_path), execute=FakeExec({})).run(
            "trivy", REPO, tmp_path / "missing"
        )


def test_all_four_analysers_are_registered_without_shell_use() -> None:
    assert set(ANALYSERS) == {"semgrep", "osv-scanner", "gitleaks", "trivy"}
    for name, analyser in ANALYSERS.items():
        argv = analyser.build(Path("/code"), "rules.yml")
        assert argv[0] == name
        assert all(isinstance(a, str) for a in argv)
    assert "--redact" in ANALYSERS["gitleaks"].build(Path("/c"), None)
