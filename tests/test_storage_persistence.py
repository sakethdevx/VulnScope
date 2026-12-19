"""Persistence: advisories, organisation records, the Alembic migration and settings secrets."""

from __future__ import annotations

import os
from datetime import UTC, date, datetime
from pathlib import Path

import pytest
from alembic import command
from alembic.config import Config
from sqlalchemy import inspect

from test_intel_normalise_dedup import adv, ghsa_item, nvd_item, osv_record
from test_org_records import RESEARCH, TODAY, example, make_verified, parse
from vulnscope.core.settings import Settings, redact_url
from vulnscope.intel.advisory import AffectedRange
from vulnscope.intel.normalise import normalise_ghsa, normalise_nvd, normalise_osv
from vulnscope.intel.store import AdvisoryRepository, SaveResult, ingest
from vulnscope.organisations.errors import RecordError
from vulnscope.organisations.loader import load_record
from vulnscope.organisations.store import OrganisationRepository
from vulnscope.storage.database import Database
from vulnscope.storage.models import Base
from vulnscope.storage.repositories import AdvisoryStore, OrganisationStore

ROOT = Path(__file__).resolve().parents[1]
EXPECTED_TABLES = {"advisories", "advisory_aliases", "advisory_tags", "organisation_records"}


@pytest.fixture
def db(tmp_path: Path) -> Database:
    database = Database(f"sqlite:///{tmp_path / 'test.db'}")
    database.create_all()
    yield database
    database.dispose()


@pytest.fixture
def repo(db: Database) -> AdvisoryRepository:
    return AdvisoryRepository(AdvisoryStore(db))


# ------------------------------------------------------------------ advisories


def test_save_get_and_lookup_by_any_alias(repo: AdvisoryRepository) -> None:
    assert repo.save(normalise_osv(osv_record())) is SaveResult.INSERTED
    for name in ("GHSA-aaaa-bbbb-cccc", "CVE-2030-0001"):
        stored = repo.get(name)
        assert stored is not None
        assert stored.summary == "Path traversal in example-lib"
    assert repo.get("CVE-1999-9999") is None


def test_saving_the_same_advisory_twice_changes_nothing(repo: AdvisoryRepository) -> None:
    a = normalise_osv(osv_record())
    assert repo.save(a) is SaveResult.INSERTED
    assert repo.save(a) is SaveResult.UNCHANGED
    assert len(repo.all()) == 1


def test_sources_merge_into_one_row_by_alias(repo: AdvisoryRepository) -> None:
    repo.save(normalise_osv(osv_record()))
    assert repo.save(normalise_nvd(nvd_item())) is SaveResult.UPDATED
    assert repo.save(normalise_ghsa(ghsa_item())) is SaveResult.UPDATED
    everything = repo.all()
    assert len(everything) == 1
    merged = everything[0]
    assert merged.id == "CVE-2030-0001"
    assert merged.sources == ("osv", "ghsa", "nvd")
    assert repo.get("GHSA-aaaa-bbbb-cccc") == merged
    assert repo.save(normalise_nvd(nvd_item())) is SaveResult.UNCHANGED


def test_a_bridging_advisory_collapses_two_stored_rows(repo: AdvisoryRepository) -> None:
    repo.save(adv("osv", "GHSA-1", summary="a"))
    repo.save(adv("osv", "PYSEC-2", summary="b"))
    assert len(repo.all()) == 2
    repo.save(adv("nvd", "CVE-1", ["GHSA-1", "PYSEC-2"]))
    rows = repo.all()
    assert [r.id for r in rows] == ["CVE-1"]
    assert rows[0].aliases == ("GHSA-1", "PYSEC-2")
    assert repo.get("PYSEC-2").id == "CVE-1"


def test_queries_by_cwe_and_ecosystem(repo: AdvisoryRepository) -> None:
    repo.save(normalise_osv(osv_record()))
    other = adv(
        "osv",
        "OSV-OTHER",
        cwes=("CWE-79",),
        affected=(AffectedRange(ecosystem="npm", package="x"),),
    )
    repo.save(other)
    assert [a.id for a in repo.by_cwe("CWE-22")] == ["CVE-2030-0001"]  # canonical id: CVE first
    assert [a.id for a in repo.by_cwe("CWE-79")] == ["OSV-OTHER"]
    assert [a.id for a in repo.by_ecosystem("PyPI")] == ["CVE-2030-0001"]
    assert repo.by_ecosystem("Go") == []


def test_ingest_is_idempotent_and_reports_counts(repo: AdvisoryRepository) -> None:
    batch = [adv("osv", f"OSV-{i}", modified=datetime(2030, 1, 1, tzinfo=UTC)) for i in range(5)]
    first = ingest(batch, repo)
    second = ingest(batch, repo)
    assert (first.inserted, first.updated, first.unchanged) == (5, 0, 0)
    assert (second.inserted, second.updated, second.unchanged) == (0, 0, 5)
    assert second.total == 5
    changed = [adv("osv", "OSV-0", summary="new", modified=datetime(2031, 1, 1, tzinfo=UTC))]
    assert ingest(changed, repo).updated == 1
    assert repo.get("OSV-0").summary == "new"


def test_stored_payload_is_plain_json_and_survives_a_new_connection(
    repo: AdvisoryRepository, db: Database, tmp_path: Path
) -> None:
    repo.save(normalise_osv(osv_record()))
    again = AdvisoryRepository(AdvisoryStore(Database(f"sqlite:///{tmp_path / 'test.db'}")))
    assert again.get("CVE-2030-0001").cwes == ("CWE-22", "CWE-23")


def test_foreign_keys_cascade_on_sqlite(db: Database, repo: AdvisoryRepository) -> None:
    repo.save(normalise_osv(osv_record()))
    store = AdvisoryStore(db)
    assert store.find_ids({"GHSA-aaaa-bbbb-cccc"}) == {"CVE-2030-0001"}
    store.replace("NEW", names={"NEW"}, payload={"id": "NEW"}, tags=[], modified=None,
                  remove_ids=["CVE-2030-0001"])  # fmt: skip
    assert store.find_ids({"CVE-2030-0001"}) == set()  # old aliases gone with the old row


# ------------------------------------------------------------------ organisations


@pytest.fixture
def orgs(db: Database) -> OrganisationRepository:
    return OrganisationRepository(OrganisationStore(db))


def test_organisation_round_trip_and_idempotence(orgs: OrganisationRepository) -> None:
    record = parse(example())
    assert orgs.save(record, today=TODAY) is True
    assert orgs.save(record, today=TODAY) is False
    assert orgs.get("example-org", today=TODAY) == record
    assert orgs.ids() == ["example-org"]
    assert orgs.get("missing") is None


def test_the_five_pilot_records_round_trip_and_stay_drafts(orgs: OrganisationRepository) -> None:
    for path in sorted(RESEARCH.glob("*.yaml")):
        record = load_record(path, today=TODAY)
        orgs.save(record, today=TODAY)
        loaded = orgs.get(record.identity.id, today=TODAY)
        assert loaded == record
        assert loaded.verification.status == "draft"
        assert loaded.verification.verified_by is None


def test_stored_status_is_computed_not_trusted(db: Database, orgs: OrganisationRepository) -> None:
    from sqlalchemy import text

    orgs.save(parse(make_verified()), today=TODAY)
    with db.transaction() as session:
        status = session.execute(text("select status from organisation_records")).scalar_one()
    assert status == "verified"
    orgs.save(parse(make_verified()), today=date(2027, 7, 1))  # more than 180 days later
    with db.transaction() as session:
        status = session.execute(text("select status from organisation_records")).scalar_one()
    assert status == "stale"


def test_a_tampered_payload_is_rejected_on_load(db: Database, orgs: OrganisationRepository) -> None:
    from sqlalchemy import text

    orgs.save(parse(example()), today=TODAY)
    store = OrganisationStore(db)
    payload = store.get("example-org")
    payload["verification"]["status"] = "verified"
    payload["verification"]["verified_by"] = "claude"
    store.save(
        "example-org", payload=payload, schema_version="0.2", status="verified", verified_on=None
    )
    with pytest.raises(RecordError):
        orgs.get("example-org", today=TODAY)
    with db.transaction() as session:
        assert session.execute(text("select count(*) from organisation_records")).scalar_one() == 1


def test_invalid_records_cannot_be_saved(orgs: OrganisationRepository) -> None:
    record = parse(example())
    broken = record.model_copy(
        update={"verification": record.verification.model_copy(update={"verified_by": "someone"})}
    )
    with pytest.raises(RecordError):
        orgs.save(broken, today=TODAY)
    assert orgs.ids() == []


# ------------------------------------------------------------------ migration


def alembic_config(url: str) -> Config:
    cfg = Config(str(ROOT / "alembic.ini"))
    cfg.set_main_option(
        "script_location", str(ROOT / "src" / "vulnscope" / "storage" / "migrations")
    )
    cfg.set_main_option("sqlalchemy.url", url)
    return cfg


def test_migration_creates_the_tables_and_matches_the_models(tmp_path: Path) -> None:
    url = f"sqlite:///{tmp_path / 'migrated.db'}"
    command.upgrade(alembic_config(url), "head")
    database = Database(url)
    assert set(inspect(database.engine).get_table_names()) >= EXPECTED_TABLES
    command.check(alembic_config(url))  # raises if the models and the migration have drifted
    assert {t for t in Base.metadata.tables} == EXPECTED_TABLES
    database.dispose()


def test_migration_is_reversible(tmp_path: Path) -> None:
    url = f"sqlite:///{tmp_path / 'down.db'}"
    command.upgrade(alembic_config(url), "head")
    command.downgrade(alembic_config(url), "base")
    database = Database(url)
    assert not (EXPECTED_TABLES & set(inspect(database.engine).get_table_names()))
    database.dispose()


@pytest.mark.integration
@pytest.mark.skipif(
    "VULNSCOPE_TEST_DATABASE_URL" not in os.environ,
    reason="set VULNSCOPE_TEST_DATABASE_URL to an empty PostgreSQL database to run",
)
def test_postgresql_round_trip() -> None:
    url = os.environ["VULNSCOPE_TEST_DATABASE_URL"]
    cfg = alembic_config(url)
    command.upgrade(cfg, "head")
    try:
        database = Database(url)
        repository = AdvisoryRepository(AdvisoryStore(database))
        assert repository.save(normalise_osv(osv_record())) is SaveResult.INSERTED
        assert repository.save(normalise_osv(osv_record())) is SaveResult.UNCHANGED
        assert repository.get("CVE-2030-0001").cwes == ("CWE-22", "CWE-23")
        command.check(cfg)
        database.dispose()
    finally:
        command.downgrade(cfg, "base")


# ------------------------------------------------------------------ settings secrets


def test_database_url_and_api_key_never_appear_in_repr() -> None:
    settings = Settings.load(
        {
            "VULNSCOPE_DATABASE_URL": "postgresql+psycopg://user:hunter2@db.example/vuln",
            "VULNSCOPE_NVD_API_KEY": "KEY-SECRET-VALUE",
        }
    )
    shown = repr(settings) + str(settings) + str(settings.model_dump())
    assert "hunter2" not in shown
    assert "KEY-SECRET-VALUE" not in shown
    assert settings.database_url.get_secret_value().endswith("@db.example/vuln")


def test_redact_url() -> None:
    assert redact_url("postgresql://u:secret@h/d") == "postgresql://u:***@h/d"
    assert redact_url("sqlite:///data/x.db") == "sqlite:///data/x.db"
