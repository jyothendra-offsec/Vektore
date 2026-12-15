"""Server-rendered pages for the ledger, quarantine review and engagement home."""

from collections.abc import Iterator
from pathlib import Path

import pytest
from fastapi.testclient import TestClient

from vektore.app import create_app
from vektore.config import Settings
from vektore.parsers import register_parser
from vektore.parsers.base import HostRecord, HostRef, Record, ServiceRecord
from vektore.storage.registry import reset_engine_cache


class TwoHostParser:
    name = "twohost"

    def detect(self, filename: str, head: bytes) -> bool:
        return head.startswith(b"TWOHOST\n")

    def parse(self, path: Path) -> Iterator[Record]:
        for ip in ("10.0.0.5", "203.0.113.9"):
            yield HostRecord(ip=ip, locator=f"/{ip}")
            yield ServiceRecord(
                host=HostRef(ip=ip), port=445, proto="tcp", state="open", locator=f"/{ip}/s"
            )


@pytest.fixture
def client(tmp_path: Path) -> Iterator[TestClient]:
    reset_engine_cache()
    with register_parser(TwoHostParser()):
        c = TestClient(
            create_app(Settings(data_dir=tmp_path / "data")), base_url="http://localhost"
        )
        c.post("/api/engagements", json={"slug": "lab", "name": "Lab", "scope": ["10.0.0.0/24"]})
        c.post(
            "/api/engagements/lab/uploads", files={"file": ("f.txt", b"TWOHOST\n", "text/plain")}
        )
        yield c


def test_engagement_home_links_to_sections(client: TestClient) -> None:
    response = client.get("/engagements/lab")
    assert response.status_code == 200
    body = response.text
    for href in (
        "/engagements/lab/missing",
        "/engagements/lab/attempts",
        "/engagements/lab/quarantine",
        "/engagements/lab/report",
    ):
        assert href in body


def test_engagement_dashboard_shows_stats_and_activity(client: TestClient) -> None:
    body = client.get("/engagements/lab").text
    assert "Hosts" in body and "Credentials" in body
    assert "Coverage" in body  # coverage progress section
    assert "Riskiest hosts" in body  # riskiest-hosts panel
    assert "Recent activity" in body
    assert "Uploaded f.txt" in body  # upload shows in the activity feed
    assert 'id="mini"' in body and "/static/dashboard.js" in body  # mini graph preview


def test_attempts_page_lists_and_has_form(client: TestClient) -> None:
    response = client.get("/engagements/lab/attempts")
    assert response.status_code == 200
    assert "<form" in response.text
    assert 'method="post"' in response.text.lower()


def test_add_attempt_via_form_redirects_and_persists(client: TestClient) -> None:
    response = client.post(
        "/engagements/lab/attempts",
        data={
            "tool": "manual",
            "target": "10.0.0.5",
            "technique": "rdp",
            "result": "fail",
            "note": "by hand",
        },
        follow_redirects=False,
    )
    assert response.status_code == 303
    assert client.get("/api/engagements/lab/attempts").json()[0]["tool"] == "manual"


def test_quarantine_page_lists_pending(client: TestClient) -> None:
    response = client.get("/engagements/lab/quarantine")
    assert response.status_code == 200
    assert "203.0.113.9" in response.text
    assert "<form" in response.text


def test_discard_via_form_redirects(client: TestClient) -> None:
    row_id = client.get("/api/engagements/lab/quarantine").json()[0]["id"]
    response = client.post(f"/engagements/lab/quarantine/{row_id}/discard", follow_redirects=False)
    assert response.status_code == 303
    assert row_id not in [r["id"] for r in client.get("/api/engagements/lab/quarantine").json()]


def test_admit_via_form_redirects_and_widens_scope(client: TestClient) -> None:
    response = client.post(
        "/engagements/lab/quarantine/admit",
        data={"value": "203.0.113.9", "reason": "client confirmed in scope"},
        follow_redirects=False,
    )
    assert response.status_code == 303
    assert client.get("/api/engagements/lab/quarantine").json() == []


def test_new_engagement_page_renders_form(client: TestClient) -> None:
    response = client.get("/engagements/new")
    assert response.status_code == 200
    body = response.text
    assert '<form method="post" action="/engagements/new"' in body
    assert 'name="scope"' in body


def test_create_engagement_via_form_redirects_to_upload(client: TestClient) -> None:
    response = client.post(
        "/engagements/new",
        data={"name": "ACME Internal", "scope": "192.0.2.0/24\nacme.example"},
        follow_redirects=False,
    )
    assert response.status_code == 303
    assert response.headers["location"] == "/engagements/acme-internal/upload"
    created = {e["slug"] for e in client.get("/api/engagements").json()}
    assert "acme-internal" in created
    scope = {s["value"] for s in client.get("/api/engagements/acme-internal").json()["scope"]}
    assert "acme.example" in scope


def test_create_engagement_rejects_empty_scope(client: TestClient) -> None:
    response = client.post(
        "/engagements/new",
        data={"name": "No Scope", "scope": "   "},
        follow_redirects=False,
    )
    assert response.status_code == 400
    assert "scope" in response.text.lower()


def test_create_engagement_rejects_unslugifiable_name(client: TestClient) -> None:
    response = client.post(
        "/engagements/new",
        data={"name": "!!!", "scope": "192.0.2.0/24"},
        follow_redirects=False,
    )
    assert response.status_code == 400


def test_upload_page_renders_dropzone(client: TestClient) -> None:
    response = client.get("/engagements/lab/upload")
    assert response.status_code == 200
    body = response.text
    assert 'x-data="uploader"' in body
    assert 'data-slug="lab"' in body
    assert "/static/app.js" in body


def test_coverage_page_shows_progress(client: TestClient) -> None:
    body = client.get("/engagements/lab/missing").text
    assert "Coverage" in body
    assert "progress-bar" in body  # checklist progress bar
    assert "data-css-width" in body  # width applied via CSP-safe scripted CSSOM


def test_credentials_page_renders(client: TestClient) -> None:
    response = client.get("/engagements/lab/credentials")
    assert response.status_code == 200
    body = response.text
    assert "Credentials" in body
    assert "Failed attempts" in body


def test_report_page_has_download_links(client: TestClient) -> None:
    response = client.get("/engagements/lab/report")
    assert response.status_code == 200
    body = response.text
    assert "Engagement report" in body
    assert "/api/engagements/lab/report.md" in body
    assert "/api/engagements/lab/report.pdf" in body


def test_audit_page_renders_and_filters(client: TestClient) -> None:
    response = client.get("/engagements/lab/audit")
    assert response.status_code == 200
    assert "Audit log" in response.text
    filtered = client.get("/engagements/lab/audit", params={"q": "no-such-action-xyz"})
    assert filtered.status_code == 200
    assert "No audit entries match" in filtered.text
