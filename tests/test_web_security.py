"""The HTML layer escapes untrusted data and ships a restrictive CSP."""

from collections.abc import Iterator
from pathlib import Path

import pytest
from fastapi.testclient import TestClient
from sqlalchemy.orm import Session

from pentest_state.app import create_app
from pentest_state.config import Settings
from pentest_state.parsers.base import HostName, HostRecord
from pentest_state.services.ingest import ingest_records
from pentest_state.services.scope import ScopeMatcher
from pentest_state.storage.evidence import EvidenceStore
from pentest_state.storage.registry import (
    ScopeItem,
    create_engagement,
    get_engine,
    reset_engine_cache,
)

XSS = "<script>alert(1)</script>"


@pytest.fixture
def client(tmp_path: Path) -> Iterator[TestClient]:
    reset_engine_cache()
    rules_dir = tmp_path / "rules"
    rules_dir.mkdir()
    # A catch-all host rule so the name-only host below produces a finding on the page.
    (rules_dir / "catch_all.yaml").write_text(
        "id: catch-all\ntitle: Catch all\nscope: host\n"
        "when:\n  - host.lacks_fact: never_present\nadvice: review {host}\n",
        encoding="utf-8",
    )
    data_dir = tmp_path / "data"
    settings = Settings(data_dir=data_dir, rules_dir=rules_dir)
    create_engagement(data_dir, "lab", XSS, ["corp.example"])
    with Session(get_engine(data_dir, "lab")) as session, session.begin():
        store = EvidenceStore(data_dir / "lab")
        ev = store.save(session, b"x", "f", None, parser_name="nmap-xml")
        ingest_records(
            session,
            ev,
            [
                HostRecord(
                    ip=None, names=[HostName(name=f"{XSS}.corp.example", kind="fqdn")], locator="/h"
                )
            ],
            ScopeMatcher([ScopeItem("domain", "*.corp.example")]),
        )
    with TestClient(create_app(settings), base_url="http://localhost") as c:
        yield c


def test_hostname_is_escaped_on_missing_page(client: TestClient) -> None:
    response = client.get("/engagements/lab/missing")
    assert response.status_code == 200
    assert XSS not in response.text
    assert "&lt;script&gt;alert(1)&lt;/script&gt;" in response.text


def test_engagement_name_is_escaped_on_index(client: TestClient) -> None:
    response = client.get("/")
    assert XSS not in response.text
    assert "&lt;script&gt;" in response.text


def test_csp_and_nosniff_headers_present(client: TestClient) -> None:
    for path in ("/", "/engagements/lab/missing", "/healthz"):
        response = client.get(path)
        assert response.headers["content-security-policy"] == "default-src 'self'"
        assert response.headers["x-content-type-options"] == "nosniff"


def test_static_css_is_served_same_origin(client: TestClient) -> None:
    response = client.get("/static/app.css")
    assert response.status_code == 200
    assert "text/css" in response.headers["content-type"]
