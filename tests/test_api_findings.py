"""Findings JSON endpoint and the server-rendered 'missing' page."""

from collections.abc import Iterator
from pathlib import Path

import pytest
from fastapi.testclient import TestClient

from pentest_state.app import create_app
from pentest_state.config import Settings
from pentest_state.storage.registry import reset_engine_cache

FIXTURES = Path(__file__).parent / "fixtures" / "third_party" / "python-libnmap"
DIONAEA = FIXTURES / "dionaea_scan.xml"


@pytest.fixture
def client(tmp_path: Path) -> Iterator[TestClient]:
    reset_engine_cache()
    with TestClient(
        create_app(Settings(data_dir=tmp_path / "data")), base_url="http://localhost"
    ) as c:
        c.post("/api/engagements", json={"slug": "lab", "name": "Lab", "scope": ["172.28.0.0/16"]})
        with DIONAEA.open("rb") as fh:
            r = c.post(
                "/api/engagements/lab/uploads",
                files={"file": (DIONAEA.name, fh, "application/xml")},
            )
        assert r.status_code == 201, r.text
        yield c


def test_findings_json(client: TestClient) -> None:
    response = client.get("/api/engagements/lab/findings")
    assert response.status_code == 200
    findings = response.json()
    by_rule = {f["rule_id"] for f in findings}
    # dionaea has 445 open and smb.signing=false, so the weakness fires and the "unchecked" rule does not.
    assert "smb-signing-disabled" in by_rule
    assert "smb-signing-unchecked" not in by_rule
    # no BloodHound evidence, but there is no DC (no 88+389), so that rule should not fire.
    assert "bloodhound-collection-missing" not in by_rule
    disabled = next(f for f in findings if f["rule_id"] == "smb-signing-disabled")
    assert disabled["entity_label"] == "172.28.1.3"
    assert disabled["severity"] == "medium"
    assert disabled["kind"] == "weakness"


def test_findings_grouped_counts(client: TestClient) -> None:
    response = client.get("/api/engagements/lab/findings")
    findings = response.json()
    # Weakness findings must sort before info ones.
    severities = [f["severity"] for f in findings]
    assert severities == sorted(severities, key=["high", "medium", "low", "info"].index)


def test_missing_page_renders(client: TestClient) -> None:
    response = client.get("/engagements/lab/missing")
    assert response.status_code == 200
    assert "text/html" in response.headers["content-type"]
    body = response.text
    assert "172.28.1.3" in body
    assert "SMB signing not required" in body
    assert "Not yet checked" in body or "coverage" in body.lower()


def test_missing_page_unknown_engagement_404(client: TestClient) -> None:
    assert client.get("/engagements/nope/missing").status_code == 404


def test_index_lists_engagements(client: TestClient) -> None:
    response = client.get("/")
    assert response.status_code == 200
    assert "Lab" in response.text
    assert "/engagements/lab/missing" in response.text
