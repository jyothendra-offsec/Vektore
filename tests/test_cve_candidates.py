"""Candidate computation, storage, and the confirmed-preserving refresh.

Engagement state (hosts, services, CPE facts) is seeded directly rather than via an
authored nmap file, and the CVE snapshot is built from the fixture feeds.
"""

import gzip
from pathlib import Path

import pytest
from sqlalchemy import select
from sqlalchemy.orm import Session

from pentest_state.cve import build, sources
from pentest_state.cve.candidates import confirm_candidate, refresh_candidates
from pentest_state.storage.evidence import EvidenceStore
from pentest_state.storage.models import (
    CveCandidate,
    CveConfidence,
    EntityType,
    Fact,
    Host,
    Service,
)
from pentest_state.storage.registry import create_engagement, get_engine, reset_engine_cache

FIX = Path(__file__).parent / "fixtures" / "cve"


def _fetcher():
    kev = (FIX / "kev.json").read_bytes()
    epss = gzip.compress((FIX / "epss.csv").read_bytes())
    edb = (FIX / "exploitdb.csv").read_bytes()
    page1 = (FIX / "nvd_page1.json").read_bytes()
    page2 = (FIX / "nvd_page2.json").read_bytes()

    def get(url: str) -> bytes:
        if url == sources.KEV_URL:
            return kev
        if url == sources.EPSS_URL:
            return epss
        if url == sources.EXPLOITDB_URL:
            return edb
        return page1 if "startIndex=0" in url else page2

    return get


def _build_cve_data(data_dir: Path) -> None:
    build.update(data_dir, get=_fetcher(), nvd_page_size=1)


def _seed_service_cpe(session: Session, store: EvidenceStore, cpe: str) -> tuple[int, int]:
    """Create a host + open service carrying one service.cpe fact. Returns (host_id, service_id)."""
    evidence = store.save(session, cpe.encode(), "seed.xml", "application/xml")
    host = Host(ip="198.51.100.10")
    session.add(host)
    session.flush()
    service = Service(host_id=host.id, port=443, proto="tcp", state="open", name="http")
    session.add(service)
    session.flush()
    session.add(
        Fact(
            entity_type=EntityType.SERVICE,
            entity_id=service.id,
            key="service.cpe",
            value=[cpe],
            evidence_id=evidence.id,
        )
    )
    session.flush()
    return host.id, service.id


@pytest.fixture
def engagement(tmp_path):
    data_dir = tmp_path / "data"
    reset_engine_cache()
    _build_cve_data(data_dir)
    create_engagement(data_dir, "lab", "Lab", ["198.51.100.0/24"])
    return data_dir


def test_refresh_creates_candidates_with_tiers(engagement):
    data_dir = engagement
    engine = get_engine(data_dir, "lab")
    with Session(engine) as session, session.begin():
        store = EvidenceStore(data_dir / "lab")
        host_id, service_id = _seed_service_cpe(session, store, "cpe:/a:apache:http_server:2.4.49")
        count = refresh_candidates(session, data_dir)
    assert count == 1
    with Session(engine) as session:
        cand = session.scalars(select(CveCandidate)).one()
        assert cand.cve_id == "CVE-2021-41773"
        assert cand.confidence == CveConfidence.MEDIUM  # KEV + high EPSS
        assert cand.host_id == host_id and cand.service_id == service_id
        assert cand.kev is True


def test_refresh_is_noop_without_cve_data(tmp_path):
    data_dir = tmp_path / "data"
    reset_engine_cache()
    create_engagement(data_dir, "lab", "Lab", ["198.51.100.0/24"])
    with Session(get_engine(data_dir, "lab")) as session, session.begin():
        store = EvidenceStore(data_dir / "lab")
        _seed_service_cpe(session, store, "cpe:/a:apache:http_server:2.4.49")
        assert refresh_candidates(session, data_dir) == 0


def test_confirmed_candidate_survives_refresh(engagement):
    data_dir = engagement
    engine = get_engine(data_dir, "lab")
    with Session(engine) as session, session.begin():
        store = EvidenceStore(data_dir / "lab")
        _seed_service_cpe(session, store, "cpe:/a:apache:http_server:2.4.49")
        refresh_candidates(session, data_dir)

    with Session(engine) as session, session.begin():
        store = EvidenceStore(data_dir / "lab")
        cand = session.scalars(select(CveCandidate)).one()
        evidence = store.save(session, b"nuclei: confirmed", "verify.txt", "text/plain")
        confirm_candidate(session, cand.id, evidence)

    # Re-running the match must not drop or duplicate the confirmed row.
    with Session(engine) as session, session.begin():
        refresh_candidates(session, data_dir)
    with Session(engine) as session:
        rows = session.scalars(select(CveCandidate)).all()
        assert len(rows) == 1
        assert rows[0].confidence == CveConfidence.CONFIRMED
        assert rows[0].evidence_id is not None


def test_refresh_drops_stale_low_medium_rows(engagement):
    data_dir = engagement
    engine = get_engine(data_dir, "lab")
    with Session(engine) as session, session.begin():
        store = EvidenceStore(data_dir / "lab")
        _seed_service_cpe(session, store, "cpe:/a:apache:http_server:2.4.49")
        refresh_candidates(session, data_dir)
    # Remove the CPE fact, then refresh: the (unconfirmed) candidate should disappear.
    with Session(engine) as session, session.begin():
        session.query(Fact).delete()
        refresh_candidates(session, data_dir)
    with Session(engine) as session:
        assert session.scalars(select(CveCandidate)).all() == []
