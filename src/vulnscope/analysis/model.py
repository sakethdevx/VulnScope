"""The common, SARIF-like finding model."""

from __future__ import annotations

from dataclasses import dataclass, field


@dataclass(frozen=True)
class RawFinding:
    """One finding as reported by a tool. Never contains secret values."""

    tool: str
    rule_id: str
    severity: str  # tool's own word, lower-cased
    message: str
    file: str
    start_line: int
    end_line: int
    cwes: tuple[str, ...] = ()
    extra: tuple[tuple[str, str], ...] = ()  # small, string-only, already sanitised


@dataclass(frozen=True)
class AnalysisResult:
    tool: str
    tool_version: str
    findings: tuple[RawFinding, ...]
    problems: tuple[str, ...] = field(default=())
