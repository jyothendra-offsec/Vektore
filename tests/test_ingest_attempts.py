"""Authentication attempts: a success stores the credential and where it worked; a failure
stores only who was tried, never the secret."""

from pathlib import Path

import pytest
from sqlalchemy import select
from sqlalchemy.orm import Session

from pentest_state.parsers.base import AttemptRecord, CredentialRef, HostRecord, HostRef
from pentest_state.services.ingest import ingest_records
from pentest_state.services.scope import ScopeMatcher
from pentest_state.storage.evidence import EvidenceStore
from pentest_state.storage.models import Attempt, Credential, CredentialValidation
from pentest_state.storage.registry import (
    ScopeItem,
    create_engagement,
    get_engine,
    reset_engine_cache,
)

SCOPE = ScopeMatcher([ScopeItem("cidr", "10.0.0.0/24")])
DC = HostRef(ip="10.0.0.5")
FS = HostRef(ip="10.0.0.6")
GOOD = CredentialRef(
    username="j.doe", domain="corp.example", secret_type="password", secret="pw-one"
)
WRONG = CredentialRef(
    username="j.doe", domain="corp.example", secret_type="password", secret="pw-wrong"
)
HASH = CredentialRef(username="svc_sql", domain="corp.example", secret_type="ntlm", secret="f" * 32)


@pytest.fixture
def session(tmp_path: Path) -> Session:
    reset_engine_cache()
    create_engagement(tmp_path, "acme", "ACME", ["10.0.0.0/24"])
    return Session(get_engine(tmp_path, "acme"))


def run(session: Session, tmp_path: Path, raw: bytes, records: list):  # noqa: ANN001, ANN201
    store = EvidenceStore(tmp_path / "acme")
    if session.in_transaction():
        session.commit()
    with session.begin():
        ev = store.save(session, raw, "f", None, parser_name="fake")
        return ingest_records(session, ev, records, SCOPE)


def attempt(host: HostRef, cred: CredentialRef, result: str, loc: str) -> AttemptRecord:
    return AttemptRecord(
        tool="nxc",
        target=host.ip or "",
        technique="smb-auth",
        result=result,
        host=host,
        credential=cred,
        locator=loc,
    )


def test_success_creates_credential_validation_and_linked_attempt(
    session: Session, tmp_path: Path
) -> None:
    summary = run(
        session,
        tmp_path,
        b"a",
        [HostRecord(ip="10.0.0.5", locator="/h"), attempt(DC, GOOD, "success", "line 3")],
    )
    assert (summary.attempts, summary.credentials) == (1, 1)
    cred = session.scalars(select(Credential)).one()
    assert (cred.username, cred.domain_name, cred.secret) == ("j.doe", "corp.example", "pw-one")
    assert [v.host.ip for v in cred.validations] == ["10.0.0.5"]
    row = session.scalars(select(Attempt)).one()
    assert row.credential_id == cred.id
    assert row.host_id == cred.validations[0].host_id
    assert (row.username, row.domain_name, row.secret_type.value) == (
        "j.doe",
        "corp.example",
        "password",
    )


def test_success_on_second_host_adds_validation_not_credential(
    session: Session, tmp_path: Path
) -> None:
    hosts = [HostRecord(ip="10.0.0.5", locator="/h1"), HostRecord(ip="10.0.0.6", locator="/h2")]
    run(session, tmp_path, b"a", [*hosts, attempt(DC, GOOD, "success", "l1")])
    run(
        session,
        tmp_path,
        b"b",
        [attempt(FS, GOOD, "success", "l2"), attempt(DC, GOOD, "success", "l3")],
    )
    cred = session.scalars(select(Credential)).one()
    assert sorted(v.host.ip for v in cred.validations) == ["10.0.0.5", "10.0.0.6"]
    assert session.query(CredentialValidation).count() == 2
    assert session.query(Attempt).count() == 3


def test_failure_stores_no_secret_and_no_credential(session: Session, tmp_path: Path) -> None:
    summary = run(
        session,
        tmp_path,
        b"a",
        [HostRecord(ip="10.0.0.5", locator="/h"), attempt(DC, WRONG, "fail", "line 3")],
    )
    assert (summary.attempts, summary.credentials) == (1, 0)
    assert session.query(Credential).count() == 0
    row = session.scalars(select(Attempt)).one()
    assert row.result.value == "fail"
    assert row.credential_id is None
    assert (row.username, row.secret_type.value) == ("j.doe", "password")
    assert "pw-wrong" not in _dump_everything(session)


def test_failure_links_only_when_secret_matches(session: Session, tmp_path: Path) -> None:
    hosts = [HostRecord(ip="10.0.0.5", locator="/h1"), HostRecord(ip="10.0.0.6", locator="/h2")]
    run(session, tmp_path, b"a", [*hosts, attempt(DC, GOOD, "success", "l1")])
    run(session, tmp_path, b"b", [attempt(FS, GOOD, "fail", "l2")])
    cred = session.scalars(select(Credential)).one()
    failed = session.scalars(select(Attempt).where(Attempt.result == "fail")).one()
    assert failed.credential_id == cred.id
    assert [v.host.ip for v in cred.validations] == ["10.0.0.5"]


def test_failure_with_different_secret_does_not_link(session: Session, tmp_path: Path) -> None:
    hosts = [HostRecord(ip="10.0.0.5", locator="/h1"), HostRecord(ip="10.0.0.6", locator="/h2")]
    run(session, tmp_path, b"a", [*hosts, attempt(DC, GOOD, "success", "l1")])
    run(session, tmp_path, b"b", [attempt(FS, WRONG, "fail", "l2")])
    failed = session.scalars(select(Attempt).where(Attempt.result == "fail")).one()
    assert failed.credential_id is None
    assert "pw-wrong" not in _dump_everything(session)


def test_failure_without_secret_does_not_link(session: Session, tmp_path: Path) -> None:
    hosts = [HostRecord(ip="10.0.0.5", locator="/h1"), HostRecord(ip="10.0.0.6", locator="/h2")]
    run(session, tmp_path, b"a", [*hosts, attempt(DC, GOOD, "success", "l1")])
    masked = CredentialRef(
        username="j.doe", domain="corp.example", secret_type="password", secret=None
    )
    run(session, tmp_path, b"b", [attempt(FS, masked, "fail", "l2")])
    failed = session.scalars(select(Attempt).where(Attempt.result == "fail")).one()
    assert failed.credential_id is None


def test_hash_follows_the_same_rules(session: Session, tmp_path: Path) -> None:
    run(
        session,
        tmp_path,
        b"a",
        [HostRecord(ip="10.0.0.5", locator="/h"), attempt(DC, HASH, "success", "l1")],
    )
    cred = session.scalars(select(Credential)).one()
    assert (cred.secret_type.value, cred.secret) == ("ntlm", "f" * 32)
    run(
        session,
        tmp_path,
        b"b",
        [attempt(DC, HASH.model_copy(update={"secret": "e" * 32}), "fail", "l2")],
    )
    assert session.query(Credential).count() == 1
    assert "e" * 32 not in _dump_everything(session)


def test_success_without_host_record_is_quarantined(session: Session, tmp_path: Path) -> None:
    summary = run(session, tmp_path, b"a", [attempt(DC, GOOD, "success", "l1")])
    assert summary.quarantined == 1
    assert session.query(Credential).count() == 0
    assert session.query(Attempt).count() == 0


def _dump_everything(session: Session) -> str:
    from sqlalchemy import inspect, text

    chunks = []
    for table in inspect(session.get_bind()).get_table_names():
        for row in session.execute(text(f"SELECT * FROM {table}")):  # noqa: S608
            chunks.append(repr(tuple(row)))
    return "\n".join(chunks)
