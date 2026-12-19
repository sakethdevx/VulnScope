"""Command builders and output parsers for each analyser. Parsers are pure and tolerant of odd
input; a malformed document raises ``ParseError`` instead of yielding partial nonsense."""

from __future__ import annotations

import json
import re
from collections.abc import Callable
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from vulnscope.analysis.model import RawFinding
from vulnscope.core.errors import VulnScopeError

_CWE = re.compile(r"CWE-(\d{1,5})", re.IGNORECASE)


class ParseError(VulnScopeError):
    """A tool's output could not be understood."""


def _load(text: str, expected: type) -> Any:
    try:
        data = json.loads(text)
    except ValueError as exc:
        raise ParseError("output is not valid JSON") from exc
    if not isinstance(data, expected):
        raise ParseError(f"expected a JSON {expected.__name__}")
    return data


def _cwes(values: Any) -> tuple[str, ...]:
    items = values if isinstance(values, list) else [values]
    found = {
        f"CWE-{int(m.group(1))}" for v in items if isinstance(v, str) for m in _CWE.finditer(v)
    }
    return tuple(sorted(found))


def _int(value: Any, default: int = 1) -> int:
    return (
        value if isinstance(value, int) and not isinstance(value, bool) and value > 0 else default
    )


def _d(value: Any) -> dict[str, Any]:
    return value if isinstance(value, dict) else {}


def _l(value: Any) -> list[Any]:
    return value if isinstance(value, list) else []


def _dicts(value: Any) -> list[dict[str, Any]]:
    """Only the mapping items of a list; anything else in it is ignored."""
    return [v for v in _l(value) if isinstance(v, dict)]


def _text(value: Any) -> str:
    return value.strip() if isinstance(value, str) else ""


def parse_semgrep(text: str) -> tuple[list[RawFinding], list[str]]:
    data = _load(text, dict)
    findings = []
    for r in _dicts(data.get("results")):
        extra = _d(r.get("extra"))
        meta = _d(extra.get("metadata"))
        findings.append(
            RawFinding(
                "semgrep", _text(r.get("check_id")), _text(extra.get("severity")).lower(),
                _text(extra.get("message")), _text(r.get("path")),
                _int(_d(r.get("start")).get("line")), _int(_d(r.get("end")).get("line")),
                _cwes(meta.get("cwe", [])),
            )
        )  # fmt: skip
    problems = [_text(e.get("message")) for e in _dicts(data.get("errors"))]
    return findings, [p for p in problems if p]


def parse_osv_scanner(text: str) -> tuple[list[RawFinding], list[str]]:
    data = _load(text, dict)
    findings = []
    for result in _dicts(data.get("results")):
        source = _text(_d(result.get("source")).get("path"))
        for package in _dicts(result.get("packages")):
            info = _d(package.get("package"))
            label = f"{_text(info.get('name'))} {_text(info.get('version'))}".strip()
            for vuln in _dicts(package.get("vulnerabilities")):
                findings.append(
                    RawFinding(
                        "osv-scanner", _text(vuln.get("id")), "unknown",
                        f"{label}: {_text(vuln.get('summary')) or _text(vuln.get('id'))}",
                        source, 1, 1, _cwes(_d(vuln.get("database_specific")).get("cwe_ids", [])),
                        (("ecosystem", _text(info.get("ecosystem"))),),
                    )
                )  # fmt: skip
    return findings, []


def parse_gitleaks(text: str) -> tuple[list[RawFinding], list[str]]:
    """Gitleaks reports include the matched secret. It is deliberately discarded here."""
    data = _load(text, list)
    findings = [
        RawFinding(
            "gitleaks", _text(r.get("RuleID")), "high", _text(r.get("Description")),
            _text(r.get("File")), _int(r.get("StartLine")), _int(r.get("EndLine")),
        )
        for r in data
        if isinstance(r, dict)
    ]  # fmt: skip
    return findings, []


def parse_trivy(text: str) -> tuple[list[RawFinding], list[str]]:
    data = _load(text, dict)
    findings = []
    for result in _dicts(data.get("Results")):
        target = _text(result.get("Target"))
        for v in _dicts(result.get("Vulnerabilities")):
            findings.append(
                RawFinding(
                    "trivy", _text(v.get("VulnerabilityID")), _text(v.get("Severity")).lower(),
                    f"{_text(v.get('PkgName'))} {_text(v.get('InstalledVersion'))}: "
                    f"{_text(v.get('Title'))}".strip(),
                    target, 1, 1, _cwes(v.get("CweIDs", [])),
                )
            )  # fmt: skip
        for s in _dicts(result.get("Secrets")):  # `Match` is not kept
            findings.append(
                RawFinding(
                    "trivy", _text(s.get("RuleID")), _text(s.get("Severity")).lower(),
                    _text(s.get("Title")), target, _int(s.get("StartLine")), _int(s.get("EndLine")),
                )
            )  # fmt: skip
    return findings, []


@dataclass(frozen=True)
class Analyser:
    name: str
    version_args: tuple[str, ...]
    build: Callable[[Path, str | None], list[str]]
    parse: Callable[[str], tuple[list[RawFinding], list[str]]]
    ok_exit_codes: frozenset[int] = frozenset({0})


def _semgrep(target: Path, ruleset: str | None) -> list[str]:
    if not ruleset:
        raise ValueError(
            "semgrep needs an explicit ruleset (a rules file or a pinned registry pack)"
        )
    return ["semgrep", "scan", "--json", "--metrics=off", "--disable-version-check", "--quiet",
            "--config", ruleset, "--", str(target)]  # fmt: skip


def _osv(target: Path, _ruleset: str | None) -> list[str]:
    return ["osv-scanner", "scan", "--format", "json", "-r", "--", str(target)]


def _gitleaks(target: Path, _ruleset: str | None) -> list[str]:
    return ["gitleaks", "detect", "--no-git", "--redact", "--report-format", "json",
            "--report-path", "/dev/stdout", "--source", str(target)]  # fmt: skip


def _trivy(target: Path, _ruleset: str | None) -> list[str]:
    return ["trivy", "fs", "--format", "json", "--quiet", "--scanners", "vuln,secret", str(target)]


ANALYSERS: dict[str, Analyser] = {
    "semgrep": Analyser("semgrep", ("--version",), _semgrep, parse_semgrep, frozenset({0, 1})),
    "osv-scanner": Analyser(
        "osv-scanner", ("--version",), _osv, parse_osv_scanner, frozenset({0, 1})
    ),
    "gitleaks": Analyser("gitleaks", ("version",), _gitleaks, parse_gitleaks, frozenset({0, 1})),
    "trivy": Analyser("trivy", ("--version",), _trivy, parse_trivy, frozenset({0})),
}
