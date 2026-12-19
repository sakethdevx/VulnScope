"""Database tables. The Alembic revision in ``migrations/versions`` must match this module
(a test runs ``alembic check``)."""

from __future__ import annotations

from datetime import date, datetime

from sqlalchemy import JSON, Date, DateTime, ForeignKey, Index, String
from sqlalchemy.orm import DeclarativeBase, Mapped, mapped_column


class Base(DeclarativeBase):
    pass


class AdvisoryRow(Base):
    __tablename__ = "advisories"

    id: Mapped[str] = mapped_column(String(128), primary_key=True)
    payload: Mapped[dict] = mapped_column(JSON, nullable=False)
    modified: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    saved_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False)


class AdvisoryAliasRow(Base):
    """Every name (id or alias) an advisory is known by; a name belongs to exactly one advisory."""

    __tablename__ = "advisory_aliases"

    name: Mapped[str] = mapped_column(String(128), primary_key=True)
    advisory_id: Mapped[str] = mapped_column(
        String(128), ForeignKey("advisories.id", ondelete="CASCADE"), nullable=False, index=True
    )


class AdvisoryTagRow(Base):
    """Query helpers derived from the payload (kind ``cwe`` or ``ecosystem``)."""

    __tablename__ = "advisory_tags"
    __table_args__ = (Index("ix_advisory_tags_kind_value", "kind", "value"),)

    advisory_id: Mapped[str] = mapped_column(
        String(128), ForeignKey("advisories.id", ondelete="CASCADE"), primary_key=True
    )
    kind: Mapped[str] = mapped_column(String(32), primary_key=True)
    value: Mapped[str] = mapped_column(String(128), primary_key=True)


class OrganisationRow(Base):
    __tablename__ = "organisation_records"

    id: Mapped[str] = mapped_column(String(64), primary_key=True)
    schema_version: Mapped[str] = mapped_column(String(16), nullable=False)
    status: Mapped[str] = mapped_column(String(16), nullable=False)
    verified_on: Mapped[date | None] = mapped_column(Date, nullable=True)
    content_sha256: Mapped[str] = mapped_column(String(64), nullable=False)
    payload: Mapped[dict] = mapped_column(JSON, nullable=False)
    saved_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False)
