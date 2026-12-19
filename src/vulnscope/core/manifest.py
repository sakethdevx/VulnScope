"""Scope manifest model, parser and validation (ARCHITECTURE section 6.1).

A manifest is the only way a target enters the system. It is written by a human after reading the
organisation's policy; no code in this project creates one. ``core`` reads only the manifest and
never imports ``organisations``: ``organisation_id`` and ``policy_verified_on`` are plain data.
"""

from __future__ import annotations

from datetime import date
from enum import StrEnum
from pathlib import Path
from typing import Annotated, Any

from pydantic import BaseModel, ConfigDict, Field, StrictBool, ValidationError, model_validator

from vulnscope.core.errors import ManifestError, ScopeViolation
from vulnscope.core.targets import (
    HostEntry,
    normalise_path_prefix,
    normalise_repository,
    parse_host_entry,
)
from vulnscope.core.yamlio import load_yaml_file

EXAMPLE_MANIFEST_NAME = "example.scope.yaml"
MANIFEST_SUFFIX = ".scope.yaml"

#: Actions that are denied under every manifest, whatever it lists. The manifest's own
#: ``forbidden_actions`` extend this set; nothing removes from it.
BASELINE_FORBIDDEN_ACTIONS = frozenset(
    {"denial-of-service", "social-engineering", "data-exfiltration"}
)


class Mode(StrEnum):
    WHITEBOX = "whitebox"
    BLACKBOX = "blackbox"


class Basis(StrEnum):
    PUBLIC_OPEN_SOURCE = "public-open-source"
    BUG_BOUNTY_PROGRAM = "bug-bounty-program"
    WRITTEN_PERMISSION = "written-permission"


#: Bases that rest on an organisation's policy or permission, so the policy-age limit applies.
POLICY_BASES = frozenset({Basis.BUG_BOUNTY_PROGRAM, Basis.WRITTEN_PERMISSION})

_Id = Annotated[str, Field(pattern=r"^[a-z0-9][a-z0-9._-]{0,63}$")]
_Text = Annotated[str, Field(min_length=1)]
_Date = Annotated[date, Field(strict=True)]  # real YAML dates only; no strings or timestamps


class _Strict(BaseModel):
    model_config = ConfigDict(extra="forbid", frozen=True)


class Target(_Strict):
    id: _Id
    mode: Mode
    description: _Text


class Authorisation(_Strict):
    basis: Basis
    evidence_url: _Text
    granted_by: _Text
    recorded_on: _Date
    expires_on: _Date
    organisation_id: _Id | None = None
    policy_verified_on: _Date | None = None


class Scope(_Strict):
    repositories: list[_Text] = Field(default_factory=list)
    hosts: list[_Text] = Field(default_factory=list)
    paths_allowed: list[_Text] = Field(default_factory=list)
    paths_denied: list[_Text] = Field(default_factory=list)
    forbidden_actions: list[_Text] = Field(default_factory=list)


class Limits(_Strict):
    max_requests_per_second: Annotated[float, Field(ge=0)]
    active_testing_allowed: StrictBool


class Reporting(_Strict):
    contact: _Text
    disclosure_policy_url: _Text


class ScopeManifest(_Strict):
    """A validated authorisation. Immutable; build it with :func:`parse_manifest`."""

    target: Target
    authorisation: Authorisation
    scope: Scope
    limits: Limits
    reporting: Reporting

    @model_validator(mode="after")
    def _consistent(self) -> ScopeManifest:
        auth, scope, limits = self.authorisation, self.scope, self.limits
        if auth.expires_on <= auth.recorded_on:
            raise ValueError("authorisation.expires_on must be after recorded_on")
        if auth.basis in POLICY_BASES and not (auth.organisation_id and auth.policy_verified_on):
            raise ValueError(
                f"basis {auth.basis.value!r} requires organisation_id and policy_verified_on"
            )
        try:
            for repo in scope.repositories:
                normalise_repository(repo)
            for host in scope.hosts:
                parse_host_entry(host)
            for prefix in (*scope.paths_allowed, *scope.paths_denied):
                normalise_path_prefix(prefix)
        except (ScopeViolation, ManifestError) as exc:
            raise ValueError(str(exc)) from exc
        if self.target.mode is Mode.WHITEBOX:
            if not scope.repositories or scope.hosts or scope.paths_allowed or scope.paths_denied:
                raise ValueError("whitebox needs repositories and must not list hosts or paths")
            if limits.active_testing_allowed or limits.max_requests_per_second:
                raise ValueError("whitebox must not allow active testing or network requests")
        else:
            if not scope.hosts or scope.repositories:
                raise ValueError("blackbox needs hosts and must not list repositories")
            if auth.basis is Basis.PUBLIC_OPEN_SOURCE:
                raise ValueError("blackbox cannot rest on the public-open-source basis")
        return self

    # --- derived, normalised views used by the guard -------------------------------------------

    @property
    def repositories(self) -> frozenset[str]:
        return frozenset(normalise_repository(r) for r in self.scope.repositories)

    @property
    def host_entries(self) -> tuple[HostEntry, ...]:
        return tuple(parse_host_entry(h) for h in self.scope.hosts)

    @property
    def allowed_prefixes(self) -> tuple[str, ...]:
        return tuple(normalise_path_prefix(p) for p in self.scope.paths_allowed)

    @property
    def denied_prefixes(self) -> tuple[str, ...]:
        return tuple(normalise_path_prefix(p) for p in self.scope.paths_denied)

    @property
    def forbidden(self) -> frozenset[str]:
        return BASELINE_FORBIDDEN_ACTIONS | {
            a.strip().lower() for a in self.scope.forbidden_actions
        }


def parse_manifest(data: Any) -> ScopeManifest:
    """Validate already-parsed YAML data; every problem is reported as one ``ManifestError``."""
    if not isinstance(data, dict):
        raise ManifestError("a manifest must be a YAML mapping")
    try:
        return ScopeManifest.model_validate(data)
    except ValidationError as exc:
        problems = "; ".join(
            f"{'.'.join(str(p) for p in e['loc']) or '(manifest)'}: {e['msg']}"
            for e in exc.errors()
        )
        raise ManifestError(f"invalid manifest: {problems}") from exc


def load_manifest(path: Path) -> ScopeManifest:
    """Load and validate one manifest file."""
    try:
        return parse_manifest(load_yaml_file(path))
    except ManifestError as exc:
        raise ManifestError(f"{path.name}: {exc}") from exc


def load_manifests(directory: Path) -> list[ScopeManifest]:
    """Load every ``*.scope.yaml`` in ``directory`` except the fictional example.

    The example manifest is documentation: it is never loaded as an authorisation. A missing
    directory yields no manifests, and with no manifests the guard denies everything.
    """
    if not directory.is_dir():
        return []
    paths = sorted(
        p for p in directory.glob(f"*{MANIFEST_SUFFIX}") if p.name != EXAMPLE_MANIFEST_NAME
    )
    manifests = [load_manifest(p) for p in paths]
    ids = [m.target.id for m in manifests]
    duplicates = sorted({i for i in ids if ids.count(i) > 1})
    if duplicates:
        raise ManifestError(f"duplicate target ids across manifests: {duplicates}")
    return manifests
