"""Organisation record persistence adapter.

Only records that already passed validation can be saved (they are ``OrganisationRecord``
instances). Loading re-validates, so a payload edited in the database cannot bypass the rules.
Saving a record never changes its status: only a human edit of the YAML can verify it.
"""

from __future__ import annotations

import json
from datetime import date

from vulnscope.organisations import rules
from vulnscope.organisations.errors import RecordError
from vulnscope.organisations.loader import effective_status, today_utc
from vulnscope.organisations.models import SCHEMA_VERSION, OrganisationRecord
from vulnscope.storage.repositories import OrganisationStore


class OrganisationRepository:
    def __init__(self, store: OrganisationStore) -> None:
        self._store = store

    def save(self, record: OrganisationRecord, *, today: date | None = None) -> bool:
        """Store ``record``; ``True`` if something changed. The status stored is computed."""
        today = today or today_utc()
        problems = rules.problems(record, record.identity.id, today)
        if problems:
            raise RecordError(record.identity.id, problems)
        return self._store.save(
            record.identity.id,
            payload=json.loads(record.model_dump_json()),
            schema_version=SCHEMA_VERSION,
            status=effective_status(record, today),
            verified_on=record.verification.verified_on,
        )

    def get(self, record_id: str, *, today: date | None = None) -> OrganisationRecord | None:
        payload = self._store.get(record_id)
        if payload is None:
            return None
        record = OrganisationRecord.model_validate_json(json.dumps(payload))
        problems = rules.problems(record, record_id, today or today_utc())
        if problems:
            raise RecordError(record_id, problems)
        return record

    def ids(self) -> list[str]:
        return self._store.ids()
