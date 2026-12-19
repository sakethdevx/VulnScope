"""Effective commitment (docs/schemas/organisation.md, "Effective commitment").

``effective(m)`` is the weakest *stated* commitment over Reach(m), the smallest set containing ``m``
that is closed under ``depends_on`` (forward) and ``conflicts_with`` (symmetric). It is computed,
never stored, and independent of the order of entries and ids. Callers must have validated the
relationships first (``rules.relationship_problems``); unknown ids are simply ignored here.
"""

from __future__ import annotations

from collections.abc import Sequence

from vulnscope.organisations.models import Mechanism

#: Weakest first.
STRENGTH: dict[str, int] = {"absent": 0, "unknown": 1, "discretionary": 2, "explicit": 3}


def reach(mechanisms: Sequence[Mechanism], start: str) -> frozenset[str]:
    """Ids reachable from ``start`` through depends_on (directed) and conflicts_with (both ways)."""
    by_id = {m.id: m for m in mechanisms}
    neighbours: dict[str, set[str]] = {i: set() for i in by_id}
    for m in mechanisms:
        for dep in m.depends_on:
            if dep in by_id:
                neighbours[m.id].add(dep)
        for other in m.conflicts_with:
            if other in by_id:
                neighbours[m.id].add(other)
                neighbours[other].add(m.id)  # symmetric even if only one side was written
    seen = {start}
    stack = [start]
    while stack:
        for nxt in neighbours.get(stack.pop(), ()):
            if nxt not in seen:
                seen.add(nxt)
                stack.append(nxt)
    return frozenset(seen)


def effective_commitments(mechanisms: Sequence[Mechanism]) -> dict[str, str]:
    """Map each mechanism id to its effective commitment."""
    by_id = {m.id: m for m in mechanisms}
    return {
        m.id: min((by_id[i].commitment for i in reach(mechanisms, m.id)), key=STRENGTH.__getitem__)
        for m in mechanisms
    }
