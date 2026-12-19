"""Target selection: only the researcher's authorised repositories, only through ScopeGuard."""

from __future__ import annotations

from collections.abc import Iterable
from dataclasses import dataclass

from vulnscope.core.guard import Action, ActionKind, ScopeGuard, Target
from vulnscope.core.manifest import Mode, ScopeManifest


@dataclass(frozen=True)
class SelectedTarget:
    repository: str
    manifest_id: str


def select_targets(manifests: Iterable[ScopeManifest], guard: ScopeGuard) -> list[SelectedTarget]:
    """Repositories of whitebox manifests that the guard currently allows to be read.

    Expired or stale manifests are skipped (and the denial is audited by the guard). Nothing outside
    the manifests can ever be returned; there is no way to add a target from here.
    """
    selected = []
    for manifest in sorted(manifests, key=lambda m: m.target.id):
        if manifest.target.mode is not Mode.WHITEBOX:
            continue
        for repo in sorted(manifest.scope.repositories):
            decision = guard.check(Target(repository=repo), Action(ActionKind.READ))
            if decision and decision.manifest_id == manifest.target.id:
                selected.append(SelectedTarget(repo, manifest.target.id))
    return selected
