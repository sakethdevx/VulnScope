"""The internal advisory schema every source is normalised into."""

from __future__ import annotations

from datetime import datetime
from typing import Annotated, Literal

from pydantic import BaseModel, ConfigDict, Field

Source = Literal["osv", "ghsa", "nvd"]
Text = Annotated[str, Field(min_length=1)]


class _Frozen(BaseModel):
    model_config = ConfigDict(extra="forbid", frozen=True)


class AffectedRange(_Frozen):
    """One affected package/repository range. Version strings are kept exactly as published."""

    ecosystem: str | None = None
    package: str | None = None
    repo: str | None = None
    range_type: str | None = None  # SEMVER | ECOSYSTEM | GIT | text description for GHSA
    introduced: tuple[str, ...] = ()
    fixed: tuple[str, ...] = ()
    last_affected: tuple[str, ...] = ()


class FixReference(_Frozen):
    """Where a fix lives. ``commit`` is a full SHA when one could be identified."""

    url: Text
    commit: str | None = None
    repo: str | None = None
    origin: str  # e.g. "osv:range", "osv:reference", "nvd:patch"


class Severity(_Frozen):
    scheme: Text  # e.g. CVSS_V3, CVSS_V4, label
    value: Text  # vector string or label as published
    score: float | None = None


class Credit(_Frozen):
    """A published credit. Only the name and role are kept (minimal personal data)."""

    name: Text
    role: str | None = None


class Advisory(_Frozen):
    id: Text
    sources: tuple[Source, ...]
    aliases: tuple[str, ...] = ()
    summary: str | None = None
    details: str | None = None
    cwes: tuple[str, ...] = ()
    affected: tuple[AffectedRange, ...] = ()
    fixes: tuple[FixReference, ...] = ()
    severities: tuple[Severity, ...] = ()
    credits: tuple[Credit, ...] = ()
    references: tuple[str, ...] = ()
    published: datetime | None = None
    modified: datetime | None = None
    withdrawn: datetime | None = None

    @property
    def names(self) -> frozenset[str]:
        """Every identifier this advisory is known by."""
        return frozenset({self.id, *self.aliases})
