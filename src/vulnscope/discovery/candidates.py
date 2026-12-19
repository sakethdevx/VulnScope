"""Run a compiled detector on an authorised repository and produce ranked ``candidate`` findings."""

from __future__ import annotations

from collections.abc import Callable, Sequence
from dataclasses import dataclass
from pathlib import Path

from vulnscope.core.audit import AuditLog
from vulnscope.core.guard import Action, ActionKind, ScopeGuard, Target
from vulnscope.core.lifecycle import Finding
from vulnscope.discovery.compile import CompiledDetector
from vulnscope.patterns.models import Pattern


@dataclass(frozen=True)
class ScanHit:
    file: str
    line: int
    rule_id: str
    message: str


#: ``(repository_url, code_directory, rule_file) -> hits``. Supplied by the caller (see __init__).
Scanner = Callable[[str, Path, Path], Sequence[ScanHit]]
_CONFIDENCE = {"low": 1, "medium": 2, "high": 3}


@dataclass(frozen=True)
class Candidate:
    finding: Finding
    pattern_id: str
    repository: str
    file: str
    line: int
    score: int
    why: tuple[str, ...]


def rank_hits(
    pattern: Pattern, hits: Sequence[ScanHit]
) -> list[tuple[ScanHit, int, tuple[str, ...]]]:
    """Deterministic ranking: pattern confidence, then files with several hits, then location.

    Preconditions and reachability are not assessed here, so they are listed as open questions
    for the reviewer, never counted as satisfied.
    """
    per_file: dict[str, int] = {}
    for h in hits:
        per_file[h.file] = per_file.get(h.file, 0) + 1
    ranked = []
    for h in hits:
        score = _CONFIDENCE[pattern.provenance.confidence] * 10 + min(per_file[h.file], 5)
        why = (
            f"pattern confidence {pattern.provenance.confidence}",
            f"{per_file[h.file]} hit(s) in this file",
            *(f"unchecked precondition: {p}" for p in pattern.preconditions),
        )
        ranked.append((h, score, why))
    return sorted(ranked, key=lambda r: (-r[1], r[0].file, r[0].line))


def discover(
    pattern: Pattern,
    compiled: CompiledDetector,
    repository: str,
    directory: Path,
    rule_file: Path,
    *,
    guard: ScopeGuard,
    audit: AuditLog,
    scan: Scanner,
) -> list[Candidate]:
    """Guard-check, write the rule, scan, and return candidates (state ``candidate``)."""
    guard.require(Target(repository=repository), Action(ActionKind.ANALYSE, "discovery"))
    rule_file.parent.mkdir(parents=True, exist_ok=True)
    rule_file.write_text(compiled.rule_text, encoding="utf-8")
    hits = scan(repository, directory, rule_file)
    candidates = []
    for n, (hit, score, why) in enumerate(rank_hits(pattern, hits), 1):
        finding = Finding(f"{pattern.id}:{repository.rsplit('/', 1)[-1]}:{n}", audit)
        candidates.append(
            Candidate(finding, pattern.id, repository, hit.file, hit.line, score, why)
        )
    return candidates
