"""De-duplicate advisories across sources through their identifiers (CVE <-> GHSA <-> OSV).

Two advisories are the same if they share any name (id or alias); the relation is closed
transitively (union-find). Merging is deterministic: the result does not depend on input order.
"""

from __future__ import annotations

from collections.abc import Iterable
from datetime import datetime

from vulnscope.intel.advisory import Advisory

_SOURCE_PRIORITY = {"osv": 0, "ghsa": 1, "nvd": 2}


def canonical_id(names: Iterable[str]) -> str:
    """Prefer a CVE id, then a GHSA id, then the lexicographically smallest name."""
    ordered = sorted(set(names))
    for prefix in ("CVE-", "GHSA-"):
        for name in ordered:
            if name.upper().startswith(prefix):
                return name
    return ordered[0]


def _union(*sides: Iterable[datetime | None], newest: bool) -> datetime | None:
    values = [v for side in sides for v in side if v is not None]
    return (max if newest else min)(values) if values else None


def _precedence(a: Advisory) -> tuple[int, float, str]:
    """Source priority first, then the most recently modified, then id (a total, stable order)."""
    stamp = a.modified.timestamp() if a.modified else 0.0
    return (min(_SOURCE_PRIORITY[s] for s in a.sources), -stamp, a.id)


def merge(advisories: Iterable[Advisory]) -> Advisory:
    """Merge advisories that are known to describe the same vulnerability."""
    items = sorted(advisories, key=_precedence)
    if not items:
        raise ValueError("nothing to merge")
    names = {n for a in items for n in a.names}
    cid = canonical_id(names)

    def pick(field: str) -> str | None:
        return next((getattr(a, field) for a in items if getattr(a, field)), None)

    def union(field: str) -> tuple:
        seen: dict[str, object] = {}
        for a in items:
            for entry in getattr(a, field):
                key = entry if isinstance(entry, str) else entry.model_dump_json()
                seen.setdefault(key, entry)
        values = list(seen.values())
        return tuple(sorted(values)) if values and isinstance(values[0], str) else tuple(values)

    return Advisory(
        id=cid,
        sources=tuple(
            sorted({s for a in items for s in a.sources}, key=_SOURCE_PRIORITY.__getitem__)
        ),
        aliases=tuple(sorted(names - {cid})),
        summary=pick("summary"),
        details=pick("details"),
        cwes=union("cwes"),
        affected=union("affected"),
        fixes=union("fixes"),
        severities=union("severities"),
        credits=union("credits"),
        references=union("references"),
        published=_union((a.published for a in items), newest=False),
        modified=_union((a.modified for a in items), newest=True),
        withdrawn=_union((a.withdrawn for a in items), newest=True),
    )


def deduplicate(advisories: Iterable[Advisory]) -> list[Advisory]:
    """Group by shared names (transitively) and merge each group. Sorted by canonical id."""
    items = list(advisories)
    parent = list(range(len(items)))

    def find(i: int) -> int:
        while parent[i] != i:
            parent[i] = parent[parent[i]]
            i = parent[i]
        return i

    owner: dict[str, int] = {}
    for index, advisory in enumerate(items):
        for name in advisory.names:
            if name in owner:
                parent[find(index)] = find(owner[name])
            else:
                owner[name] = index
    groups: dict[int, list[Advisory]] = {}
    for index, advisory in enumerate(items):
        groups.setdefault(find(index), []).append(advisory)
    return sorted((merge(g) for g in groups.values()), key=lambda a: a.id)
