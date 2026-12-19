"""Benchmark cases built from admitted corpus pairs, and the sealed-test-split gate."""

from __future__ import annotations

from collections.abc import Iterable
from dataclasses import dataclass
from typing import Literal

from vulnscope.core.audit import AuditLog
from vulnscope.core.errors import HumanApprovalRequired
from vulnscope.core.targets import normalise_repository
from vulnscope.corpus.pair import CorpusPair, Label, admitted

Purpose = Literal["iterate", "report"]
BENCHMARK_VERSION_PREFIX = "bench"


@dataclass(frozen=True)
class BenchmarkCase:
    id: str
    repository: str
    advisory_id: str
    cwe: str
    vulnerable_commit: str
    fixed_commit: str
    label: Label
    split: str
    tier: str


def cases_from_pairs(
    pairs: Iterable[CorpusPair], split: str, *, purpose: Purpose, audit: AuditLog, actor: str
) -> list[BenchmarkCase]:
    """Admitted pairs of ``split``. The ``test`` split is available for ``purpose='report'`` only.

    Every request for the sealed split is written to the audit log, so use of it is traceable.
    """
    if split not in {"dev", "test"}:
        raise ValueError("split must be 'dev' or 'test'")
    if split == "test":
        if purpose != "report":
            raise HumanApprovalRequired(
                "the sealed test split may be used only for a reported evaluation, not iteration"
            )
        audit.record(
            actor=actor, action="benchmark:test-split", target="corpus", decision="allow",
            reason="reported evaluation",
        )  # fmt: skip
    return [
        BenchmarkCase(
            id=p.id,
            repository=normalise_repository(p.repository),
            advisory_id=p.advisory_id,
            cwe=p.cwe,
            vulnerable_commit=p.vulnerable_commit,
            fixed_commit=p.fixed_commit,
            label=p.label,  # type: ignore[arg-type]  # admitted pairs always have a label
            split=p.split,
            tier=p.tier,
        )
        for p in sorted(pairs, key=lambda p: p.id)
        if p.split == split and admitted(p)
    ]


def benchmark_version(cases: Iterable[BenchmarkCase]) -> str:
    """A content-derived version, so a changed benchmark is a different benchmark."""
    import hashlib

    digest = hashlib.sha256()
    for c in sorted(cases, key=lambda c: c.id):
        digest.update(f"{c.id}|{c.vulnerable_commit}|{c.fixed_commit}|{c.label.file}|".encode())
        digest.update(f"{c.label.start_line}-{c.label.end_line}\n".encode())
    return f"{BENCHMARK_VERSION_PREFIX}-{digest.hexdigest()[:12]}"
