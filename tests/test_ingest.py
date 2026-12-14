from pathlib import Path

import pytest
from sqlalchemy import select
from sqlalchemy.orm import Session

from pentest_state.parsers.base import (
    AccountRecord,
    AttemptRecord,
    CredentialRecord,
    DomainRecord,
    FactRecord,
    HostName,
    HostRecord,
    HostRef,
    ServiceRecord,
    ServiceRef,
)
from pentest_state.services.ingest import ingest_records
from pentest_state.services.scope import ScopeMatcher
from pentest_state.storage.evidence import EvidenceStore
from pentest_state.storage.models import (
    Account,
    Attempt,
    Credential,
    Domain,
    Fact,
    Host,
    Quarantine,
    Service,
)
from pentest_state.storage.registry import (
    ScopeItem,
    create_engagement,
    get_engine,
    reset_engine_cache,
)

SCOPE = ScopeMatcher([ScopeItem("cidr", "10.0.0.0/24"), ScopeItem("domain", "*.corp.example")])


@pytest.fixture
def session(tmp_path: Path) -> Session:
    reset_engine_cache()
    create_engagement(tmp_path, "acme", "ACME", ["10.0.0.0/24", "corp.example"])
    return Session(get_engine(tmp_path, "acme"))


@pytest.fixture
def store(tmp_path: Path) -> EvidenceStore:
    return EvidenceStore(tmp_path / "acme")


def run(session: Session, store: EvidenceStore, records: list, scope: ScopeMatcher = SCOPE):  # noqa: ANN001, ANN201
    if session.in_transaction():
        session.commit()
    with session.begin():
        ev = store.save(session, b"raw", "f", None, parser_name="fake")
        summary = ingest_records(session, ev, records, scope)
    return summary


def test_host_service_fact_are_created_with_provenance(
    session: Session, store: EvidenceStore
) -> None:
    host_ref = HostRef(ip="10.0.0.5")
    summary = run(
        session,
        store,
        [
            HostRecord(
                ip="10.0.0.5",
                names=[HostName(name="dc01.corp.example", kind="fqdn")],
                locator="/h[1]",
            ),
            ServiceRecord(
                host=host_ref,
                port=445,
                proto="tcp",
                state="open",
                name="microsoft-ds",
                locator="/h[1]/p[1]",
            ),
            FactRecord(
                entity=ServiceRef(host=host_ref, port=445, proto="tcp"),
                key="smb.signing",
                value=False,
                locator="/h[1]/p[1]/s",
            ),
            FactRecord(entity=host_ref, key="os.family", value="Windows", locator="/h[1]/os"),
        ],
    )
    assert summary.hosts_created == 1
    assert summary.services == 1
    assert summary.facts == 2
    assert summary.quarantined == 0
    host = session.scalars(select(Host)).one()
    assert host.ip == "10.0.0.5"
    assert [a.name for a in host.aliases] == ["dc01.corp.example"]
    svc = session.scalars(select(Service)).one()
    assert (svc.port, svc.proto, svc.state, svc.name) == (445, "tcp", "open", "microsoft-ds")
    facts = {f.key: f for f in session.scalars(select(Fact))}
    assert facts["smb.signing"].value is False
    assert facts["smb.signing"].entity_id == svc.id
    assert facts["smb.signing"].locator == "/h[1]/p[1]/s"
    assert facts["smb.signing"].evidence.parser_name == "fake"
    assert facts["os.family"].entity_id == host.id


def test_reimport_is_idempotent_for_entities(session: Session, store: EvidenceStore) -> None:
    records = [
        HostRecord(ip="10.0.0.5", locator="/h[1]"),
        ServiceRecord(
            host=HostRef(ip="10.0.0.5"), port=445, proto="tcp", state="open", locator="/h[1]/p[1]"
        ),
    ]
    run(session, store, records)
    summary = run(session, store, records)
    assert summary.hosts_created == 0
    assert summary.hosts_updated == 1
    assert session.query(Host).count() == 1
    assert session.query(Service).count() == 1


def test_out_of_scope_host_and_its_children_are_quarantined(
    session: Session, store: EvidenceStore
) -> None:
    ref = HostRef(ip="203.0.113.7")
    summary = run(
        session,
        store,
        [
            HostRecord(ip="203.0.113.7", locator="/h[2]"),
            ServiceRecord(host=ref, port=80, proto="tcp", state="open", locator="/h[2]/p[1]"),
            FactRecord(entity=ref, key="os.family", value="Linux", locator="/h[2]/os"),
        ],
    )
    assert summary.hosts_created == 0
    assert summary.quarantined == 3
    assert session.query(Host).count() == 0
    rows = session.scalars(select(Quarantine)).all()
    assert {r.entity_type.value for r in rows} == {"host", "service"}
    assert all(r.reason for r in rows)
    assert rows[0].payload["ip"] == "203.0.113.7"
    assert rows[0].locator == "/h[2]"


def test_record_for_unknown_host_is_quarantined(session: Session, store: EvidenceStore) -> None:
    summary = run(
        session,
        store,
        [
            ServiceRecord(
                host=HostRef(ip="10.0.0.9"), port=22, proto="tcp", state="open", locator="/x"
            )
        ],
    )
    assert summary.quarantined == 1
    assert session.scalars(select(Quarantine)).one().reason == "unknown host 10.0.0.9"


def test_name_only_host_adopts_ip_later(session: Session, store: EvidenceStore) -> None:
    run(
        session,
        store,
        [HostRecord(names=[HostName(name="dc01.corp.example", kind="fqdn")], locator="/a")],
    )
    assert session.scalars(select(Host)).one().ip is None
    summary = run(
        session,
        store,
        [
            HostRecord(
                ip="10.0.0.5", names=[HostName(name="DC01.corp.example", kind="fqdn")], locator="/b"
            )
        ],
    )
    assert summary.hosts_created == 0
    assert summary.hosts_updated == 1
    host = session.scalars(select(Host)).one()
    assert host.ip == "10.0.0.5"


def test_name_only_host_out_of_domain_scope_is_quarantined(
    session: Session, store: EvidenceStore
) -> None:
    summary = run(
        session,
        store,
        [HostRecord(names=[HostName(name="x.other.example", kind="fqdn")], locator="/a")],
    )
    assert summary.quarantined == 1
    assert session.query(Host).count() == 0


def test_alias_owned_by_another_host_is_not_moved(session: Session, store: EvidenceStore) -> None:
    run(
        session,
        store,
        [
            HostRecord(
                ip="10.0.0.5", names=[HostName(name="srv.corp.example", kind="fqdn")], locator="/a"
            )
        ],
    )
    summary = run(
        session,
        store,
        [
            HostRecord(
                ip="10.0.0.6", names=[HostName(name="srv.corp.example", kind="fqdn")], locator="/b"
            )
        ],
    )
    assert summary.hosts_created == 1
    assert summary.warnings == [
        "alias srv.corp.example already belongs to 10.0.0.5; not moved to 10.0.0.6"
    ]
    hosts = {h.ip: [a.name for a in h.aliases] for h in session.scalars(select(Host))}
    assert hosts == {"10.0.0.5": ["srv.corp.example"], "10.0.0.6": []}


def test_domain_account_credential_attempt(session: Session, store: EvidenceStore) -> None:
    summary = run(
        session,
        store,
        [
            HostRecord(ip="10.0.0.5", locator="/h"),
            DomainRecord(name="CORP.EXAMPLE", netbios="CORP", sid="S-1-5-21-1-2-3", locator="/d"),
            AccountRecord(
                domain="corp.example",
                name="J.Doe",
                kind="user",
                sid="S-1-5-21-1-2-3-1105",
                locator="/u",
            ),
            AccountRecord(
                domain="corp.example",
                name="DC01$",
                kind="computer",
                host=HostRef(ip="10.0.0.5"),
                locator="/c",
            ),
            CredentialRecord(
                username="j.doe",
                domain="corp.example",
                secret_type="password",
                secret="Winter2026!",
                locator="/cr",
            ),
            AttemptRecord(
                tool="nxc",
                target="10.0.0.5",
                technique="smb-login",
                result="success",
                host=HostRef(ip="10.0.0.5"),
                credential=("j.doe", "corp.example", "password", "Winter2026!"),
                locator="/at",
            ),
        ],
    )
    assert (summary.domains, summary.accounts, summary.credentials, summary.attempts) == (
        1,
        2,
        1,
        1,
    )
    domain = session.scalars(select(Domain)).one()
    assert (domain.name, domain.netbios) == ("corp.example", "CORP")
    accounts = {a.name: a for a in session.scalars(select(Account))}
    assert accounts["j.doe"].domain_id == domain.id
    assert accounts["dc01$"].host_id == session.scalars(select(Host)).one().id
    cred = session.scalars(select(Credential)).one()
    assert cred.account_id == accounts["j.doe"].id
    attempt = session.scalars(select(Attempt)).one()
    assert attempt.source.value == "parsed"
    assert attempt.credential_id == cred.id
    assert attempt.evidence_id is not None


def test_facts_about_unknown_service_are_quarantined(
    session: Session, store: EvidenceStore
) -> None:
    run(session, store, [HostRecord(ip="10.0.0.5", locator="/h")])
    summary = run(
        session,
        store,
        [
            FactRecord(
                entity=ServiceRef(host=HostRef(ip="10.0.0.5"), port=3389, proto="tcp"),
                key="rdp.nla",
                value=True,
                locator="/f",
            )
        ],
    )
    assert summary.quarantined == 1
    assert session.query(Fact).count() == 0
