"""Persistence (Phase 2): SQLAlchemy 2 tables, an Alembic migration, and generic repositories.

PostgreSQL is the target database; SQLite is the zero-setup local default and what unit tests use.
Repositories store plain JSON payloads and keys, never domain types, because ``storage`` sits at
the bottom of the layering and may import only ``core``. ``intel`` and ``organisations`` hold the
thin adapters that translate their models to and from these payloads.
"""
