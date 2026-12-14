from pathlib import Path

import pytest
from alembic.autogenerate import compare_metadata
from alembic.migration import MigrationContext
from sqlalchemy.exc import IntegrityError
from sqlalchemy.orm import Session

from pentest_state.storage.models import (
    Attempt,
    AttemptResult,
    AttemptSource,
    Base,
    EntityType,
    Evidence,
    Fact,
    Host,
    HostAlias,
    Service,
)
from pentest_state.storage.registry import create_engagement, get_engine, reset_engine_cache


@pytest.fixture
def session(tmp_path: Path) -> Session:
    reset_engine_cache()
    create_engagement(tmp_path, "acme", "ACME", ["10.0.0.0/8"])
    return Session(get_engine(tmp_path, "acme"))


def test_migrations_match_models(session: Session) -> None:
    with session.get_bind().connect() as conn:
        ctx = MigrationContext.configure(conn)
        diff = compare_metadata(ctx, Base.metadata)
    assert diff == []


def test_fact_roundtrip_with_json_value(session: Session) -> None:
    with session.begin():
        ev = Evidence(sha256="a" * 64, original_filename="x", size=1, content_type=None)
        host = Host(ip="10.0.0.5")
        session.add_all([ev, host])
        session.flush()
        session.add(
            Fact(
                entity_type=EntityType.HOST,
                entity_id=host.id,
                key="smb.signing",
                value=False,
                evidence_id=ev.id,
                locator="line 12",
            )
        )
    fact = session.query(Fact).one()
    assert fact.value is False
    assert fact.evidence.sha256 == "a" * 64


def test_host_ip_is_unique(session: Session) -> None:
    with pytest.raises(IntegrityError), session.begin():
        session.add_all([Host(ip="10.0.0.5"), Host(ip="10.0.0.5")])


def test_name_only_host_allowed(session: Session) -> None:
    with session.begin():
        host = Host(ip=None)
        host.aliases.append(HostAlias(name="dc01.corp.example", kind="fqdn"))
        session.add(host)
    assert session.query(Host).one().aliases[0].name == "dc01.corp.example"


def test_service_unique_per_host_port_proto(session: Session) -> None:
    with session.begin():
        host = Host(ip="10.0.0.5")
        session.add(host)
        session.flush()
        session.add(Service(host_id=host.id, port=445, proto="tcp", state="open"))
    with pytest.raises(IntegrityError), session.begin():
        session.add(Service(host_id=host.id, port=445, proto="tcp", state="open"))


def test_attempt_enums(session: Session) -> None:
    with session.begin():
        session.add(
            Attempt(
                tool="nxc",
                target="10.0.0.5",
                technique="smb-login",
                result=AttemptResult.FAIL,
                source=AttemptSource.USER,
            )
        )
    attempt = session.query(Attempt).one()
    assert attempt.result is AttemptResult.FAIL
    assert attempt.source is AttemptSource.USER
    assert attempt.timestamp is not None
