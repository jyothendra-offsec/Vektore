import threading
from pathlib import Path

import pytest
from sqlalchemy import inspect, text

from pentest_state.storage import registry
from pentest_state.storage.registry import (
    InvalidSlugError,
    create_engagement,
    engagement_dir,
    get_engine,
    list_engagements,
    validate_slug,
)


@pytest.mark.parametrize("slug", ["acme", "acme-2026", "a", "x" * 64, "0-9"])
def test_valid_slugs(slug: str) -> None:
    assert validate_slug(slug) == slug


@pytest.mark.parametrize("slug", ["", "Acme", "acme_2026", "../etc", "a b", "x" * 65, "a/b", "a.b"])
def test_invalid_slugs(slug: str) -> None:
    with pytest.raises(InvalidSlugError):
        validate_slug(slug)


def test_engagement_dir_rejects_bad_slug(tmp_path: Path) -> None:
    with pytest.raises(InvalidSlugError):
        engagement_dir(tmp_path, "../escape")


def test_create_engagement_makes_dir_db_and_row(tmp_path: Path) -> None:
    info = create_engagement(tmp_path, "acme", "ACME Corp", ["10.0.0.0/24", "corp.example"])
    assert info.slug == "acme"
    assert (tmp_path / "acme" / "engagement.db").is_file()
    assert (tmp_path / "acme" / "evidence").is_dir()
    assert info.name == "ACME Corp"
    assert sorted(e.value for e in info.scope) == ["10.0.0.0/24", "corp.example"]
    kinds = {e.value: e.kind for e in info.scope}
    assert kinds["10.0.0.0/24"] == "cidr"
    assert kinds["corp.example"] == "domain"


@pytest.mark.parametrize("scope", [[], [" ", ""]])
def test_create_engagement_requires_scope(tmp_path: Path, scope: list[str]) -> None:
    with pytest.raises(ValueError, match="scope"):
        create_engagement(tmp_path, "acme", "ACME", scope)
    assert not (tmp_path / "acme").exists()


def test_create_engagement_twice_fails(tmp_path: Path) -> None:
    create_engagement(tmp_path, "acme", "ACME", ["10.0.0.0/8"])
    with pytest.raises(FileExistsError):
        create_engagement(tmp_path, "acme", "ACME again", ["10.0.0.0/8"])


def test_database_uses_wal_and_foreign_keys(tmp_path: Path) -> None:
    create_engagement(tmp_path, "acme", "ACME", ["10.0.0.0/8"])
    engine = get_engine(tmp_path, "acme")
    with engine.connect() as conn:
        assert conn.execute(text("PRAGMA journal_mode")).scalar() == "wal"
        assert conn.execute(text("PRAGMA foreign_keys")).scalar() == 1


def test_migrations_create_all_tables(tmp_path: Path) -> None:
    create_engagement(tmp_path, "acme", "ACME", ["10.0.0.0/8"])
    engine = get_engine(tmp_path, "acme")
    tables = set(inspect(engine).get_table_names())
    expected = {
        "engagement",
        "scope_entries",
        "hosts",
        "host_aliases",
        "services",
        "domains",
        "accounts",
        "credentials",
        "credential_validations",
        "facts",
        "attempts",
        "evidence",
        "quarantine",
        "audit_log",
        "waivers",
        "alembic_version",
    }
    assert expected <= tables


def test_get_engine_is_cached(tmp_path: Path) -> None:
    create_engagement(tmp_path, "acme", "ACME", ["10.0.0.0/8"])
    assert get_engine(tmp_path, "acme") is get_engine(tmp_path, "acme")


def test_get_engine_missing_engagement(tmp_path: Path) -> None:
    with pytest.raises(FileNotFoundError):
        get_engine(tmp_path, "nope")


def test_list_engagements(tmp_path: Path) -> None:
    create_engagement(tmp_path, "beta", "Beta", ["10.0.0.0/8"])
    create_engagement(tmp_path, "alpha", "Alpha", ["192.0.2.0/24"])
    (tmp_path / "not-an-engagement").mkdir()
    (tmp_path / "stray.txt").write_text("x")
    found = list_engagements(tmp_path)
    assert [e.slug for e in found] == ["alpha", "beta"]
    assert found[0].scope[0].value == "192.0.2.0/24"


def test_concurrent_first_open_migrates_once(tmp_path: Path) -> None:
    create_engagement(tmp_path, "acme", "ACME", ["10.0.0.0/8"])
    registry.reset_engine_cache()
    errors: list[BaseException] = []

    def open_it() -> None:
        try:
            with get_engine(tmp_path, "acme").connect() as conn:
                conn.execute(text("SELECT count(*) FROM hosts")).scalar()
        except BaseException as exc:  # noqa: BLE001
            errors.append(exc)

    threads = [threading.Thread(target=open_it) for _ in range(8)]
    for t in threads:
        t.start()
    for t in threads:
        t.join()
    assert errors == []


@pytest.fixture(autouse=True)
def _fresh_cache() -> None:
    registry.reset_engine_cache()
