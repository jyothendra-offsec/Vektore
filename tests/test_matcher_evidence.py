"""Weakness findings carry links to the evidence that triggered them, and a stable key."""

from pathlib import Path

import pytest
from sqlalchemy.orm import Session

from pentest_state.parsers.base import FactRecord, HostRecord, HostRef, ServiceRecord
from pentest_state.rules.loader import load_rules_from_text
from pentest_state.rules.matcher import evaluate
from pentest_state.services.ingest import ingest_records
from pentest_state.services.scope import ScopeMatcher
from pentest_state.storage.evidence import EvidenceStore
from pentest_state.storage.registry import (
    ScopeItem,
    create_engagement,
    get_engine,
    reset_engine_cache,
)

SCOPE = ScopeMatcher([ScopeItem("cidr", "10.0.0.0/24")])


@pytest.fixture
def session(tmp_path: Path) -> Session:
    reset_engine_cache()
    create_engagement(tmp_path, "acme", "ACME", ["10.0.0.0/24"])
    return Session(get_engine(tmp_path, "acme"))


def test_fact_predicate_attaches_evidence(session: Session, tmp_path: Path) -> None:
    store = EvidenceStore(tmp_path / "acme")
    with session.begin():
        ev = store.save(session, b"<nmap/>", "scan.xml", "application/xml", parser_name="nmap-xml")
        ingest_records(
            session,
            ev,
            [
                HostRecord(ip="10.0.0.5", locator="/h"),
                ServiceRecord(
                    host=HostRef(ip="10.0.0.5"), port=445, proto="tcp", state="open", locator="/s"
                ),
                FactRecord(
                    entity=HostRef(ip="10.0.0.5"),
                    key="smb.signing_required",
                    value=False,
                    locator="/h/hostscript/script[@id='smb-security-mode']",
                ),
            ],
            SCOPE,
        )
        sha = ev.sha256
    rules = load_rules_from_text(
        "id: smb-signing-disabled\ntitle: SMB signing not required\nscope: host\nkind: weakness\nseverity: medium\n"
        "when:\n  - host.fact_equals: {key: smb.signing_required, value: false}\nadvice: relay\n"
    )
    (finding,) = evaluate(session, rules)
    assert finding.key == "smb-signing-disabled:host:" + str(finding.entity_id)
    assert len(finding.evidence) == 1
    ref = finding.evidence[0]
    assert ref.sha256 == sha
    assert ref.fact_key == "smb.signing_required"
    assert ref.locator == "/h/hostscript/script[@id='smb-security-mode']"


def test_coverage_finding_has_no_evidence(session: Session, tmp_path: Path) -> None:
    store = EvidenceStore(tmp_path / "acme")
    with session.begin():
        ev = store.save(session, b"x", "f", None, parser_name="nmap-xml")
        ingest_records(
            session,
            ev,
            [
                HostRecord(ip="10.0.0.5", locator="/h"),
                ServiceRecord(
                    host=HostRef(ip="10.0.0.5"), port=445, proto="tcp", state="open", locator="/s"
                ),
            ],
            SCOPE,
        )
    rules = load_rules_from_text(
        "id: smb-signing-unchecked\ntitle: T\nscope: host\n"
        "when:\n  - host.has_open_port: 445\n  - host.lacks_fact: smb.signing_required\nadvice: a\n"
    )
    (finding,) = evaluate(session, rules)
    assert finding.evidence == []
    assert finding.key == "smb-signing-unchecked:host:" + str(finding.entity_id)


def test_engagement_finding_key_uses_label(session: Session, tmp_path: Path) -> None:
    store = EvidenceStore(tmp_path / "acme")
    with session.begin():
        ev = store.save(session, b"x", "f", None, parser_name="other")
        ingest_records(session, ev, [HostRecord(ip="10.0.0.5", locator="/h")], SCOPE)
    rules = load_rules_from_text(
        "id: no-service-scan-imported\ntitle: T\nscope: engagement\n"
        "when:\n  - engagement.lacks_evidence_from: nmap-xml\nadvice: a\n"
    )
    (finding,) = evaluate(session, rules)
    assert finding.key == "no-service-scan-imported:engagement:engagement"
