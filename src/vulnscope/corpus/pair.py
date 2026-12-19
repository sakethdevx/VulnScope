"""A curated vulnerable/fixed pair and the admission rubric (PROJECT_PLAN, Phase 3).

A repository is referenced by URL and commit hash only, never mirrored. Pairs are human data:
``curated_by`` may not look like an automated actor, and a pair that does not meet the rubric
cannot be admitted to the benchmark (tier ``C`` pairs are kept but excluded from it).
"""

from __future__ import annotations

import re
from datetime import date
from pathlib import Path
from typing import Annotated, Literal

from pydantic import BaseModel, ConfigDict, Field

from vulnscope.core.actors import is_automated_actor
from vulnscope.core.errors import ManifestError
from vulnscope.core.targets import normalise_repository
from vulnscope.core.yamlio import load_yaml_file

Sha = Annotated[str, Field(pattern=r"^[0-9a-f]{40}$")]
Text = Annotated[str, Field(min_length=1)]
MIN_ROOT_CAUSE_CHARS = 120  # a sentence or two; the curator explains the cause in their own words
_CWE = re.compile(r"^CWE-\d{1,5}$")


class _Closed(BaseModel):
    model_config = ConfigDict(extra="forbid", frozen=True, strict=True)


class Label(_Closed):
    """Ground truth: where the vulnerable code is, and who says so."""

    file: Text
    start_line: Annotated[int, Field(ge=1)]
    end_line: Annotated[int, Field(ge=1)]
    function: str | None = None
    provenance: Text  # e.g. "curator read the fix diff and the advisory"


class CorpusPair(_Closed):
    id: Annotated[str, Field(pattern=r"^[a-z0-9][a-z0-9._-]{0,63}$")]
    advisory_id: Text
    cwe: Text
    repository: Text
    language: Text
    vulnerable_commit: Sha  # the fix commit's parent, or the last vulnerable commit
    fixed_commit: Sha
    split: Literal["dev", "test"]
    tier: Literal["A", "B", "C"]  # A understood and reproducible, B understood, C excluded
    root_cause: Text  # in the curator's own words
    label: Label | None
    fix_is_focused: bool  # one concern; not a refactor, merge or dependency bump
    fix_removes_weakness: bool  # verified, not merely nearby code changed
    licence_permits_excerpts: bool
    curated_by: Text
    curated_on: date
    notes: str | None = None


def admission_problems(pair: CorpusPair) -> list[str]:
    """Reasons ``pair`` cannot be admitted to the benchmark; empty means admissible."""
    out: list[str] = []
    if pair.tier == "C":
        out.append("tier C is excluded from the benchmark")
    if not _CWE.match(pair.cwe):
        out.append(f"cwe must look like CWE-79, got {pair.cwe!r}")
    try:
        normalise_repository(pair.repository)
    except Exception as exc:  # noqa: BLE001 - any normalisation failure is a rubric failure
        out.append(f"repository is not a plain https URL ({exc})")
    if pair.vulnerable_commit == pair.fixed_commit:
        out.append("vulnerable_commit and fixed_commit must differ")
    if len(pair.root_cause.strip()) < MIN_ROOT_CAUSE_CHARS:
        out.append(
            f"root_cause needs at least {MIN_ROOT_CAUSE_CHARS} characters in the curator's words"
        )
    if pair.label is None:
        out.append("the vulnerable location is not labelled")
    elif pair.label.end_line < pair.label.start_line:
        out.append("label ends before it starts")
    if not pair.fix_is_focused:
        out.append("the fix is not focused (refactor, merge or dependency bump)")
    if not pair.fix_removes_weakness:
        out.append("it is not verified that the fix removes the weakness")
    if not pair.licence_permits_excerpts:
        out.append("the licence does not permit storing short excerpts")
    if is_automated_actor(pair.curated_by):
        out.append(f"curated_by {pair.curated_by!r} looks like an automated actor")
    return out


def admitted(pair: CorpusPair) -> bool:
    return not admission_problems(pair)


def load_pair(path: Path) -> CorpusPair:
    try:
        data = load_yaml_file(path)
        return CorpusPair.model_validate(data)
    except ManifestError:
        raise
    except Exception as exc:
        raise ManifestError(f"{path.name}: invalid corpus pair: {exc}") from exc


def load_pairs(directory: Path) -> list[CorpusPair]:
    """Every ``*.pair.yaml`` in ``directory``; a missing directory is an empty corpus."""
    if not directory.is_dir():
        return []
    pairs = [load_pair(p) for p in sorted(directory.glob("*.pair.yaml"))]
    ids = [p.id for p in pairs]
    duplicates = sorted({i for i in ids if ids.count(i) > 1})
    if duplicates:
        raise ManifestError(f"duplicate pair ids: {duplicates}")
    return pairs
