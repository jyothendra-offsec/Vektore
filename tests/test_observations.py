"""Current state follows the newest observation, not the order files were uploaded."""

from datetime import datetime
from pathlib import Path

import pytest
from sqlalchemy import select
from sqlalchemy.orm import Session

from pentest_state.parsers.base import FactRecord, HostRecord, HostRef, ServiceRecord, ServiceRef
from pentest_state.services.ingest import ingest_records
from pentest_state.services.scope import ScopeMatcher
from pentest_state.storage.evidence import EvidenceStore
from pentest_state.storage.models import EntityType, Fact, Host, Service
from pentest_state.storage.queries import current_facts
from pentest_state.storage.registry import (
    ScopeItem,
    create_engagement,
    get_engine,
    reset_engine_cache,
)

OLD = datetime(2026, 1, 10, 9, 0, 0)
NEW = datetime(2026, 1, 12, 9, 0, 0)
SCOPE = ScopeMatcher([ScopeItem("cidr", "10.0.0.0/24")])
REF = HostRef(ip="10.0.0.5")
SVC = ServiceRef(host=REF, port=445, proto="tcp")


def observation(when: datetime, state: str, signing: bool) -> list:  # noqa: ANN401
    return [
        HostRecord(ip="10.0.0.5", observed_at=when, locator="/h"),
        ServiceRecord(host=REF, port=445, proto="tcp", state=state, observed_at=when, locator="/p"),
        FactRecord(entity=SVC, key="smb.signing", value=signing, observed_at=when, locator="/s"),
    ]


@pytest.fixture
def session(tmp_path: Path) -> Session:
    reset_engine_cache()
    create_engagement(tmp_path, "acme", "ACME", ["10.0.0.0/24"])
    return Session(get_engine(tmp_path, "acme"))


def ingest(session: Session, tmp_path: Path, raw: bytes, records: list) -> None:  # noqa: ANN401
    store = EvidenceStore(tmp_path / "acme")
    if session.in_transaction():
        session.commit()
    with session.begin():
        ev = store.save(session, raw, "f", None, parser_name="fake")
        ingest_records(session, ev, records, SCOPE)


@pytest.mark.parametrize("order", ["old-then-new", "new-then-old"])
def test_newest_observation_wins(session: Session, tmp_path: Path, order: str) -> None:
    uploads = [
        (b"old", observation(OLD, "open", False)),
        (b"new", observation(NEW, "closed", True)),
    ]
    if order == "new-then-old":
        uploads.reverse()
    for raw, records in uploads:
        ingest(session, tmp_path, raw, records)

    service = session.scalars(select(Service)).one()
    assert service.state == "closed"
    assert service.observed_at == NEW
    assert session.scalars(select(Host)).one().last_seen == NEW

    facts = session.scalars(select(Fact).order_by(Fact.observed_at)).all()
    assert [f.observed_at for f in facts] == [OLD, NEW]
    current = current_facts(session, EntityType.SERVICE, service.id)
    assert current["smb.signing"].value is True
    assert current["smb.signing"].observed_at == NEW


def test_untimed_observation_counts_as_now(session: Session, tmp_path: Path) -> None:
    ingest(session, tmp_path, b"timed", observation(NEW, "open", False))
    ingest(
        session,
        tmp_path,
        b"untimed",
        [ServiceRecord(host=REF, port=445, proto="tcp", state="filtered", locator="/p")],
    )
    service = session.scalars(select(Service)).one()
    assert service.state == "filtered"
    assert service.observed_at > NEW
