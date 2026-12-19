"""Load and validate organisation records; compute staleness; the human verification gate."""

from __future__ import annotations

from datetime import UTC, date, datetime, timedelta
from pathlib import Path
from typing import Any

from pydantic import ValidationError

from vulnscope.core.errors import HumanApprovalRequired, ManifestError
from vulnscope.core.lifecycle import Actor, ActorKind
from vulnscope.core.yamlio import load_yaml_file
from vulnscope.organisations import rules
from vulnscope.organisations.errors import RecordError
from vulnscope.organisations.models import SCHEMA_VERSION, OrganisationRecord

RECORD_SUFFIX = ".yaml"


def today_utc() -> date:
    return datetime.now(UTC).date()


def parse_record(data: Any, *, stem: str, today: date | None = None) -> OrganisationRecord:
    """Validate parsed YAML. Raises ``RecordError`` listing every problem found."""
    today = today or today_utc()
    if not isinstance(data, dict):
        raise RecordError(stem, ["a record must be a YAML mapping"])
    version = data.get("schema_version")
    if version != SCHEMA_VERSION:
        raise RecordError(
            stem, [f"unknown schema_version {version!r}; this loader reads only {SCHEMA_VERSION!r}"]
        )
    try:
        record = OrganisationRecord.model_validate(data)
    except ValidationError as exc:
        raise RecordError(
            stem,
            [f"{'.'.join(str(p) for p in e['loc'])}: {e['msg']}" for e in exc.errors()],
        ) from exc
    found = rules.problems(record, stem, today)
    if found:
        raise RecordError(stem, found)
    return record


def load_record(path: Path, *, today: date | None = None) -> OrganisationRecord:
    try:
        data = load_yaml_file(path)
    except ManifestError as exc:
        raise RecordError(path.name, [str(exc)]) from exc
    return parse_record(data, stem=path.stem, today=today)


def load_records(directory: Path, *, today: date | None = None) -> list[OrganisationRecord]:
    """Load every ``<id>.yaml`` in ``directory`` (the Markdown notes are not records)."""
    if not directory.is_dir():
        return []
    return [load_record(p, today=today) for p in sorted(directory.glob(f"*{RECORD_SUFFIX}"))]


# ------------------------------------------------------------------------------ staleness


def effective_status(record: OrganisationRecord, today: date) -> str:
    """``draft``, ``verified`` or ``stale`` (computed; ``stale`` is never stored).

    A verified record is stale once more than ``max_age_days`` have passed (exactly
    ``max_age_days`` is still fresh), or if a ``policy_change`` was logged after ``verified_on``.
    """
    ver = record.verification
    if ver.status == "draft" or ver.verified_on is None:
        return "draft"
    if today - ver.verified_on > timedelta(days=ver.max_age_days):
        return "stale"
    for entry in record.correction_log:
        if entry.kind == "policy_change" and (entry.found_on or entry.logged_on) > ver.verified_on:
            return "stale"
    return "verified"


def verify_record(
    record: OrganisationRecord, actor: Actor, *, verified_on: date, today: date | None = None
) -> OrganisationRecord:
    """Return a verified copy of ``record``; only a human actor may do this.

    This never sets ``human_read_on``. A human must already have recorded it on every cited source,
    so verification cannot be conjured by calling this function.
    """
    if actor.kind is not ActorKind.HUMAN:
        raise HumanApprovalRequired(f"only a human can verify a record ({actor.name!r})")
    candidate = record.model_copy(
        update={
            "verification": record.verification.model_copy(
                update={
                    "status": "verified",
                    "verified_by": actor.name,
                    "verified_on": verified_on,
                    "next_review_due": verified_on
                    + timedelta(days=record.verification.max_age_days),
                }
            )
        }
    )
    found = rules.problems(candidate, record.identity.id, today or today_utc())
    if found:
        raise RecordError(record.identity.id, found)
    return candidate
