"""Markdown report: confirmed findings only, evidence links, secrets masked, waived dropped."""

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
            c.post(
                "/api/engagements/lab/uploads",
                files={"file": (DIONAEA.name, fh, "application/xml")},
            )
        yield c


def test_report_is_markdown_with_findings_and_evidence(client: TestClient) -> None:
    response = client.get("/api/engagements/lab/report.md")
    assert response.status_code == 200
    assert "text/markdown" in response.headers["content-type"]
    body = response.text
    assert body.startswith("# ")
    assert "Lab" in body
    assert "172.28.0.0/16" in body
    # The confirmed weakness and its evidence link appear.
    assert "SMB signing not required" in body
    assert "172.28.1.3" in body
    assert "smb-security-mode" in body  # the fact locator
    sha_line = [ln for ln in body.splitlines() if "/api/engagements/lab/evidence/" in ln]
    assert sha_line, "expected an evidence link"
    # Coverage items are not report findings.
    assert "not yet checked" not in body.lower()


def test_report_excludes_waived_findings(client: TestClient) -> None:
    finding = next(
        f
        for f in client.get("/api/engagements/lab/findings").json()
        if f["rule_id"] == "smb-signing-disabled"
    )
    client.post(
        "/api/engagements/lab/waivers",
        json={
            "rule_id": finding["rule_id"],
            "entity_type": finding["entity_type"],
            "entity_ref": str(finding["entity_id"]),
            "status": "not_applicable",
            "reason": "accepted risk for this lab host",
        },
    )
    body = client.get("/api/engagements/lab/report.md").text
    findings_section = body.split("## Findings", 1)[1].split("##", 1)[0]
    assert "SMB signing not required" not in findings_section
    assert "No confirmed findings." in findings_section
    waived_section = body.split("## Waived", 1)[1]
    assert "SMB signing not required" in waived_section
    assert "accepted risk for this lab host" in waived_section


def test_evidence_download_is_attachment(client: TestClient) -> None:
    sha = client.get("/api/engagements/lab/uploads").json()[0]["sha256"]
    response = client.get(f"/api/engagements/lab/evidence/{sha}")
    assert response.status_code == 200
    assert "attachment" in response.headers.get("content-disposition", "")
    assert b"<nmaprun" in response.content


def test_evidence_download_bad_sha_404(client: TestClient) -> None:
    assert client.get("/api/engagements/lab/evidence/" + "a" * 64).status_code == 404
    assert client.get("/api/engagements/lab/evidence/not-a-sha").status_code == 422
