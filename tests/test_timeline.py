"""Engagement timeline: event gathering, positions, and the page."""

from collections.abc import Iterator
from datetime import UTC, datetime, timedelta
from pathlib import Path

import pytest
from fastapi.testclient import TestClient
from sqlalchemy.orm import Session

from pentest_state.app import create_app
from pentest_state.config import Settings
from pentest_state.services.timeline import build_timeline
from pentest_state.storage.evidence import EvidenceStore
from pentest_state.storage.models import (
    Credential,
    CveCandidate,
    CveConfidence,
    EntityType,
    Fact,
    Host,
    SecretType,
    Service,
)
from pentest_state.storage.registry import create_engagement, get_engine, reset_engine_cache


def _seed(data_dir: Path) -> None:
    create_engagement(data_dir, "lab", "Lab", ["198.51.100.0/24"])
    base = datetime(2026, 1, 1, 9, 0, tzinfo=UTC).replace(tzinfo=None)
    with Session(get_engine(data_dir, "lab")) as session, session.begin():
        store = EvidenceStore(data_dir / "lab")
        ev = store.save(session, b"seed", "scan.xml", "application/xml", parser_name="nmap")
        # Place events at spaced times so positions span the track.
        ev.uploaded_at = base
        host = Host(ip="198.51.100.10")
        session.add(host)
        session.flush()
        service = Service(host_id=host.id, port=80, proto="tcp", state="open", name="http")
        session.add(service)
        session.add(
            Fact(
                entity_type=EntityType.HOST,
                entity_id=host.id,
                key="os",
                value="linux",
                evidence_id=ev.id,
            )
        )
        session.flush()
        cred = Credential(
            username="alice", domain_name="corp", secret_type=SecretType.NTLM, secret="a" * 32
        )
        cred.created_at = base + timedelta(hours=1)
        session.add(cred)
        confirmed = CveCandidate(
            cve_id="CVE-2021-41773",
            host_id=host.id,
            service_id=service.id,
            confidence=CveConfidence.CONFIRMED,
        )
        confirmed.created_at = base + timedelta(hours=2)
        session.add(confirmed)
        # A low-confidence candidate must NOT appear (its time is not stable).
        session.add(
            CveCandidate(cve_id="CVE-2000-0001", host_id=host.id, confidence=CveConfidence.LOW)
        )


@pytest.fixture
def data_dir(tmp_path: Path) -> Path:
    reset_engine_cache()
    d = tmp_path / "data"
    _seed(d)
    return d


@pytest.fixture
def client(data_dir: Path) -> Iterator[TestClient]:
    with TestClient(create_app(Settings(data_dir=data_dir)), base_url="http://localhost") as c:
        yield c


def test_build_timeline_events_and_positions(data_dir: Path) -> None:
    with Session(get_engine(data_dir, "lab")) as session:
        tl = build_timeline(session)
    kinds = [e.kind for e in tl.chronological]
    assert kinds == ["upload", "credential", "cve"]  # low-confidence CVE excluded, in order
    upload = next(e for e in tl.events if e.kind == "upload")
    assert "scan.xml" in upload.label and "nmap" in upload.label and "1 fact" in upload.label
    # First event sits at 0%, last at 100%.
    assert tl.chronological[0].pos == 0.0
    assert tl.chronological[-1].pos == 100.0


def test_timeline_page_renders(client: TestClient) -> None:
    body = client.get("/engagements/lab/timeline").text
    assert "Engagement timeline" in body
    assert "CVE-2021-41773" in body
    assert "CVE-2000-0001" not in body  # low-confidence excluded
    assert "tl-track" in body  # the visual timeline lanes


def test_timeline_page_empty(tmp_path: Path) -> None:
    reset_engine_cache()
    d = tmp_path / "data"
    create_engagement(d, "empty", "Empty", ["10.0.0.0/24"])
    with TestClient(create_app(Settings(data_dir=d)), base_url="http://localhost") as c:
        body = c.get("/engagements/empty/timeline").text
    assert "No events yet" in body
