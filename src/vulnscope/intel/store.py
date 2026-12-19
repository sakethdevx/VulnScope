"""Advisory persistence adapter: ``Advisory`` <-> JSON payloads in ``storage``.

Saving merges with anything already stored under any shared name (CVE <-> GHSA <-> OSV), so the
store holds one row per vulnerability. Saving the same data twice changes nothing.
"""

from __future__ import annotations

from collections.abc import Iterable
from dataclasses import dataclass
from enum import StrEnum

from vulnscope.intel.advisory import Advisory
from vulnscope.intel.dedup import merge
from vulnscope.storage.repositories import AdvisoryStore


class SaveResult(StrEnum):
    INSERTED = "inserted"
    UPDATED = "updated"
    UNCHANGED = "unchanged"


def tags_for(advisory: Advisory) -> set[tuple[str, str]]:
    tags = {("cwe", c) for c in advisory.cwes}
    tags |= {("ecosystem", a.ecosystem) for a in advisory.affected if a.ecosystem}
    return tags


class AdvisoryRepository:
    def __init__(self, store: AdvisoryStore) -> None:
        self._store = store

    def save(self, advisory: Advisory) -> SaveResult:
        found = self._store.find_ids(advisory.names)
        existing = [Advisory.model_validate(p) for p in self._store.get_many(found).values()]
        merged = merge([advisory, *existing])
        payload = merged.model_dump(mode="json")
        if found == {merged.id} and existing and existing[0] == merged:
            return SaveResult.UNCHANGED
        self._store.replace(
            merged.id,
            names=merged.names,
            payload=payload,
            tags=tags_for(merged),
            modified=merged.modified,
            remove_ids=found,
        )
        return SaveResult.UPDATED if found else SaveResult.INSERTED

    def get(self, name: str) -> Advisory | None:
        payload = self._store.get(name)
        return Advisory.model_validate(payload) if payload else None

    def by_cwe(self, cwe: str) -> list[Advisory]:
        return self._load(self._store.ids_by_tag("cwe", cwe))

    def by_ecosystem(self, ecosystem: str) -> list[Advisory]:
        return self._load(self._store.ids_by_tag("ecosystem", ecosystem))

    def all(self) -> list[Advisory]:
        return self._load(self._store.all_ids())

    def _load(self, ids: Iterable[str]) -> list[Advisory]:
        payloads = self._store.get_many(ids)
        return [Advisory.model_validate(payloads[i]) for i in sorted(payloads)]


@dataclass(frozen=True)
class IngestReport:
    inserted: int = 0
    updated: int = 0
    unchanged: int = 0

    @property
    def total(self) -> int:
        return self.inserted + self.updated + self.unchanged


def ingest(advisories: Iterable[Advisory], repository: AdvisoryRepository) -> IngestReport:
    """Save every advisory; idempotent (a second run reports everything as unchanged)."""
    counts = {r: 0 for r in SaveResult}
    for advisory in advisories:
        counts[repository.save(advisory)] += 1
    return IngestReport(
        counts[SaveResult.INSERTED], counts[SaveResult.UPDATED], counts[SaveResult.UNCHANGED]
    )
