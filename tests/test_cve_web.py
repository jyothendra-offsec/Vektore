"""Web layer for the CVE engine: candidates page/API, confirm, and the data status page."""

import gzip
from collections.abc import Iterator
from pathlib import Path

import pytest
from fastapi.testclient import TestClient
from sqlalchemy.orm import Session

from pentest_state.app import create_app
from pentest_state.config import Settings
from pentest_state.cve import build, sources
from pentest_state.storage.evidence import EvidenceStore
from pentest_state.storage.models import EntityType, Fact, Host, Service
from pentest_state.storage.registry import get_engine, reset_engine_cache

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


def _seed_service_cpe(data_dir: Path, slug: str, cpe: str) -> None:
    with Session(get_engine(data_dir, slug)) as session, session.begin():
        store = EvidenceStore(data_dir / slug)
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


@pytest.fixture
def data_dir(tmp_path: Path) -> Path:
    return tmp_path / "data"


@pytest.fixture
def client(data_dir: Path) -> Iterator[TestClient]:
    reset_engine_cache()
    with TestClient(create_app(Settings(data_dir=data_dir)), base_url="http://localhost") as c:
        yield c


def _ready(client: TestClient, data_dir: Path) -> None:
    _build_cve_data(data_dir)
    client.post(
        "/api/engagements", json={"slug": "lab", "name": "Lab", "scope": ["198.51.100.0/24"]}
    )
    _seed_service_cpe(data_dir, "lab", "cpe:/a:apache:http_server:2.4.49")
    assert client.post("/api/engagements/lab/cve/refresh").json()["candidates"] == 1


def test_candidates_api_lists_and_filters(client, data_dir):
    _ready(client, data_dir)
    rows = client.get("/api/engagements/lab/cve/candidates").json()
    assert len(rows) == 1
    cand = rows[0]
    assert cand["cve_id"] == "CVE-2021-41773"
    assert cand["confidence"] == "medium" and cand["kev"] is True
    assert cand["nvd_url"].endswith("CVE-2021-41773")
    assert cand["service"].startswith("443/tcp")

    assert client.get("/api/engagements/lab/cve/candidates?tier=low").json() == []
    assert len(client.get("/api/engagements/lab/cve/candidates?tier=medium").json()) == 1


def test_candidates_page_renders(client, data_dir):
    _ready(client, data_dir)
    html = client.get("/engagements/lab/cve").text
    assert "CVE-2021-41773" in html
    assert "CVE candidates" in html


def test_confirm_requires_evidence_and_promotes(client, data_dir):
    _ready(client, data_dir)
    cand_id = client.get("/api/engagements/lab/cve/candidates").json()[0]["id"]

    # No file -> validation error.
    assert client.post(f"/api/engagements/lab/cve/{cand_id}/confirm").status_code == 422

    ok = client.post(
        f"/api/engagements/lab/cve/{cand_id}/confirm",
        files={"file": ("nuclei.txt", b"[CVE-2021-41773] confirmed", "text/plain")},
    )
    assert ok.status_code == 200, ok.text
    body = ok.json()
    assert body["confidence"] == "confirmed" and body["evidence_sha256"]

    audit = client.get("/api/engagements/lab/audit").json()
    assert any(a["action"] == "cve.confirm" for a in audit)


def test_confirm_unknown_candidate_is_404(client, data_dir):
    _ready(client, data_dir)
    resp = client.post(
        "/api/engagements/lab/cve/9999/confirm",
        files={"file": ("x.txt", b"x", "text/plain")},
    )
    assert resp.status_code == 404


def test_cve_data_status_and_update(client, data_dir, monkeypatch):
    # Before any data: status says it does not exist, and the coverage page warns.
    client.post(
        "/api/engagements", json={"slug": "lab", "name": "Lab", "scope": ["198.51.100.0/24"]}
    )
    assert client.get("/api/cve-data").json()["exists"] is False
    assert "CVE matching unavailable" in client.get("/engagements/lab/missing").text

    # The update button downloads data; stub the network with the fixture feeds.
    orig = build.update
    monkeypatch.setattr(build, "update", lambda dd: orig(dd, get=_fetcher(), nvd_page_size=1))
    resp = client.post("/cve-data/update", follow_redirects=False)
    assert resp.status_code == 303

    status = client.get("/api/cve-data").json()
    assert status["exists"] is True
    assert {s["source"] for s in status["sources"]} == {"nvd", "kev", "epss", "exploitdb"}
    assert "CVE matching unavailable" not in client.get("/engagements/lab/missing").text


def test_cve_data_page_renders(client, data_dir):
    _build_cve_data(data_dir)
    html = client.get("/cve-data").text
    assert "CVE data snapshot" in html
    assert "Update CVE data now" in html


def test_confirmed_candidate_appears_in_report(client, data_dir):
    _ready(client, data_dir)
    cand_id = client.get("/api/engagements/lab/cve/candidates").json()[0]["id"]
    client.post(
        f"/api/engagements/lab/cve/{cand_id}/confirm",
        files={"file": ("nuclei.txt", b"[CVE-2021-41773] confirmed", "text/plain")},
    )
    report = client.get("/api/engagements/lab/report.md").text
    assert "## Confirmed CVEs" in report
    assert "CVE-2021-41773" in report


def test_unconfirmed_candidate_stays_out_of_report(client, data_dir):
    _ready(client, data_dir)
    report = client.get("/api/engagements/lab/report.md").text
    assert "## Confirmed CVEs" not in report
