"""Generic repositories over JSON payloads. No domain types: see the package docstring."""

from __future__ import annotations

import hashlib
import json
from collections.abc import Iterable
from datetime import UTC, date, datetime
from typing import Any

from sqlalchemy import delete, select

from vulnscope.storage.database import Database
from vulnscope.storage.models import (
    AdvisoryAliasRow,
    AdvisoryRow,
    AdvisoryTagRow,
    OrganisationRow,
)


def _now() -> datetime:
    return datetime.now(UTC)


def payload_sha256(payload: dict[str, Any]) -> str:
    """Stable hash of a JSON payload (sorted keys)."""
    canonical = json.dumps(payload, sort_keys=True, separators=(",", ":"), ensure_ascii=False)
    return hashlib.sha256(canonical.encode("utf-8")).hexdigest()


class AdvisoryStore:
    def __init__(self, db: Database) -> None:
        self._db = db

    def find_ids(self, names: Iterable[str]) -> set[str]:
        """Ids of stored advisories known by any of ``names`` (as id or alias)."""
        wanted = set(names)
        if not wanted:
            return set()
        with self._db.transaction() as session:
            rows = session.execute(
                select(AdvisoryAliasRow.advisory_id).where(AdvisoryAliasRow.name.in_(wanted))
            )
            return {r[0] for r in rows}

    def get(self, name: str) -> dict[str, Any] | None:
        """Payload of the advisory known as ``name`` (id or alias)."""
        with self._db.transaction() as session:
            alias = session.get(AdvisoryAliasRow, name)
            row = session.get(AdvisoryRow, alias.advisory_id) if alias else None
            return dict(row.payload) if row else None

    def get_many(self, ids: Iterable[str]) -> dict[str, dict[str, Any]]:
        wanted = set(ids)
        with self._db.transaction() as session:
            rows = session.execute(select(AdvisoryRow).where(AdvisoryRow.id.in_(wanted)))
            return {r.id: dict(r.payload) for r in rows.scalars()}

    def replace(
        self,
        advisory_id: str,
        *,
        names: Iterable[str],
        payload: dict[str, Any],
        tags: Iterable[tuple[str, str]],
        modified: datetime | None,
        remove_ids: Iterable[str] = (),
    ) -> None:
        """Atomically drop ``remove_ids`` (and ``advisory_id``) then store the advisory afresh."""
        doomed = {*remove_ids, advisory_id}
        with self._db.transaction() as session:
            session.execute(delete(AdvisoryRow).where(AdvisoryRow.id.in_(doomed)))
            session.execute(
                delete(AdvisoryAliasRow).where(AdvisoryAliasRow.advisory_id.in_(doomed))
            )
            session.execute(delete(AdvisoryTagRow).where(AdvisoryTagRow.advisory_id.in_(doomed)))
            session.flush()
            session.add(
                AdvisoryRow(id=advisory_id, payload=payload, modified=modified, saved_at=_now())
            )
            session.flush()
            session.add_all(
                AdvisoryAliasRow(name=n, advisory_id=advisory_id) for n in sorted(set(names))
            )
            session.add_all(
                AdvisoryTagRow(advisory_id=advisory_id, kind=k, value=v)
                for k, v in sorted(set(tags))
            )

    def ids_by_tag(self, kind: str, value: str) -> list[str]:
        with self._db.transaction() as session:
            rows = session.execute(
                select(AdvisoryTagRow.advisory_id)
                .where(AdvisoryTagRow.kind == kind, AdvisoryTagRow.value == value)
                .order_by(AdvisoryTagRow.advisory_id)
            )
            return [r[0] for r in rows]

    def all_ids(self) -> list[str]:
        with self._db.transaction() as session:
            return [r[0] for r in session.execute(select(AdvisoryRow.id).order_by(AdvisoryRow.id))]


class OrganisationStore:
    def __init__(self, db: Database) -> None:
        self._db = db

    def save(
        self,
        record_id: str,
        *,
        payload: dict[str, Any],
        schema_version: str,
        status: str,
        verified_on: date | None,
    ) -> bool:
        """Upsert. Returns ``False`` if an identical payload and status were already stored."""
        digest = payload_sha256(payload)
        with self._db.transaction() as session:
            row = session.get(OrganisationRow, record_id)
            if row and row.content_sha256 == digest and row.status == status:
                return False
            if row is None:
                row = OrganisationRow(id=record_id)
                session.add(row)
            row.schema_version, row.status, row.verified_on = schema_version, status, verified_on
            row.content_sha256, row.payload, row.saved_at = digest, payload, _now()
            return True

    def get(self, record_id: str) -> dict[str, Any] | None:
        with self._db.transaction() as session:
            row = session.get(OrganisationRow, record_id)
            return dict(row.payload) if row else None

    def ids(self) -> list[str]:
        with self._db.transaction() as session:
            return [
                r[0]
                for r in session.execute(select(OrganisationRow.id).order_by(OrganisationRow.id))
            ]
