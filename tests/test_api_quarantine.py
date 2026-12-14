"""Scope quarantine review: list what fell outside scope, discard it, or admit it to scope."""

from collections.abc import Iterator
from pathlib import Path

import pytest
from fastapi.testclient import TestClient
from sqlalchemy import select
from sqlalchemy.orm import Session

from pentest_state.app import create_app
from pentest_state.config import Settings
from pentest_state.parsers import register_parser
from pentest_state.parsers.base import FactRecord, HostRecord, HostRef, Record, ServiceRecord
from pentest_state.services.scope import ScopeMatcher
from pentest_state.storage.models import AuditLog, Host, Quarantine, Service
from pentest_state.storage.registry import get_engine, load_engagement, reset_engine_cache


class TwoHostParser:
    """Test-only: emits two hosts, one in 10.0.0.0/24 and one outside, each with a service and fact."""

    name = "twohost"

    def detect(self, filename: str, head: bytes) -> bool:
        return head.startswith(b"TWOHOST\n")

    def parse(self, path: Path) -> Iterator[Record]:
        for ip, loc in (("10.0.0.5", "/h1"), ("203.0.113.9", "/h2")):
            yield HostRecord(ip=ip, locator=loc)
            yield ServiceRecord(
                host=HostRef(ip=ip), port=445, proto="tcp", state="open", locator=f"{loc}/s"
            )
            yield FactRecord(
                entity=HostRef(ip=ip), key="smb.signing_required", value=False, locator=f"{loc}/f"
            )


@pytest.fixture
def data_dir(tmp_path: Path) -> Path:
    return tmp_path / "data"


@pytest.fixture
def client(data_dir: Path) -> Iterator[TestClient]:
    reset_engine_cache()
    with register_parser(TwoHostParser()):
        c = TestClient(create_app(Settings(data_dir=data_dir)), base_url="http://localhost")
        c.post("/api/engagements", json={"slug": "lab", "name": "Lab", "scope": ["10.0.0.0/24"]})
        r = c.post(
            "/api/engagements/lab/uploads", files={"file": ("f.txt", b"TWOHOST\n", "text/plain")}
        )
        assert r.status_code == 201, r.text
        yield c


def counts(data_dir: Path) -> dict[str, int]:
    with Session(get_engine(data_dir, "lab")) as s:
        return {
            "hosts": s.query(Host).count(),
            "services": s.query(Service).count(),
            "pending": s.query(Quarantine).filter_by(status="pending").count(),
        }


def test_in_scope_host_imported_out_of_scope_quarantined(
    client: TestClient, data_dir: Path
) -> None:
    assert counts(data_dir) == {"hosts": 1, "services": 1, "pending": 3}
    rows = client.get("/api/engagements/lab/quarantine").json()
    assert len(rows) == 3
    assert {r["entity_type"] for r in rows} == {"host", "service"}
    assert all("203.0.113.9" in str(r["payload"]) for r in rows)
    assert all(r["reason"] for r in rows)


def test_discard_one_row(client: TestClient, data_dir: Path) -> None:
    row_id = client.get("/api/engagements/lab/quarantine").json()[0]["id"]
    response = client.post(f"/api/engagements/lab/quarantine/{row_id}/discard")
    assert response.status_code == 200
    remaining = client.get("/api/engagements/lab/quarantine").json()
    assert row_id not in [r["id"] for r in remaining]
    with Session(get_engine(data_dir, "lab")) as s:
        audit = s.scalars(select(AuditLog).where(AuditLog.action == "quarantine.discard")).all()
        assert len(audit) == 1


def test_admit_entry_replays_now_in_scope_records(client: TestClient, data_dir: Path) -> None:
    response = client.post(
        "/api/engagements/lab/quarantine/admit",
        json={"value": "203.0.113.9", "reason": "client confirmed this host is in scope"},
    )
    assert response.status_code == 200, response.text
    body = response.json()
    assert body["admitted"] == 3
    assert body["still_quarantined"] == 0
    assert counts(data_dir) == {"hosts": 2, "services": 2, "pending": 0}
    # the admitted host is added as exactly its own /32, never wider
    scope = {s.value for s in load_engagement(data_dir, "lab").scope}
    assert "203.0.113.9/32" in scope
    with Session(get_engine(data_dir, "lab")) as s:
        admit = s.scalars(select(AuditLog).where(AuditLog.action == "scope.admit")).one()
        assert admit.detail["reason"] == "client confirmed this host is in scope"
        assert admit.detail["scope"] == "203.0.113.9/32"
        # the admitted host now carries its fact with provenance
        host = s.scalar(select(Host).where(Host.ip == "203.0.113.9"))
        assert host is not None


def test_admit_unrelated_host_leaves_rows_pending(client: TestClient, data_dir: Path) -> None:
    response = client.post(
        "/api/engagements/lab/quarantine/admit",
        json={"value": "198.51.100.7", "reason": "separate host, also in scope"},
    )
    assert response.status_code == 200
    body = response.json()
    assert body["admitted"] == 0
    assert body["still_quarantined"] == 3
    assert counts(data_dir)["pending"] == 3


def test_admit_refuses_a_wider_cidr(client: TestClient, data_dir: Path) -> None:
    response = client.post(
        "/api/engagements/lab/quarantine/admit",
        json={"value": "203.0.113.0/24", "reason": "trying to widen"},
    )
    assert response.status_code == 422
    # nothing was admitted and no scope entry was added
    assert counts(data_dir)["pending"] == 3
    scope = {s.value for s in load_engagement(data_dir, "lab").scope}
    assert "203.0.113.0/24" not in scope


def test_admit_requires_a_value_and_a_reason(client: TestClient) -> None:
    assert (
        client.post(
            "/api/engagements/lab/quarantine/admit", json={"value": "  ", "reason": "x"}
        ).status_code
        == 422
    )
    assert (
        client.post(
            "/api/engagements/lab/quarantine/admit", json={"value": "203.0.113.9", "reason": " "}
        ).status_code
        == 422
    )


def _scope_matcher(data_dir: Path) -> ScopeMatcher:
    return ScopeMatcher(load_engagement(data_dir, "lab").scope)


def test_admit_domain_is_exact_not_subdomain(client: TestClient, data_dir: Path) -> None:
    # Admitting corp.example.com must NOT pull in a.corp.example.com.
    response = client.post(
        "/api/engagements/lab/quarantine/admit",
        json={"value": "corp.example.com", "reason": "this host is in scope"},
    )
    assert response.status_code == 200, response.text
    scope = {s.value for s in load_engagement(data_dir, "lab").scope}
    assert "corp.example.com" in scope
    matcher = _scope_matcher(data_dir)
    assert matcher.name_in_scope("corp.example.com")
    assert not matcher.name_in_scope("a.corp.example.com")


def test_admit_wildcard_domain_matches_subdomains(client: TestClient, data_dir: Path) -> None:
    # The operator opts into the subtree explicitly with a wildcard.
    response = client.post(
        "/api/engagements/lab/quarantine/admit",
        json={"value": "*.corp.example.com", "reason": "whole subtree is in scope"},
    )
    assert response.status_code == 200, response.text
    matcher = _scope_matcher(data_dir)
    assert matcher.name_in_scope("corp.example.com")
    assert matcher.name_in_scope("a.corp.example.com")


def test_admit_ipv6_host_becomes_128(client: TestClient, data_dir: Path) -> None:
    response = client.post(
        "/api/engagements/lab/quarantine/admit",
        json={"value": "2001:db8::1", "reason": "ipv6 host confirmed in scope"},
    )
    assert response.status_code == 200, response.text
    scope = {s.value for s in load_engagement(data_dir, "lab").scope}
    assert "2001:db8::1/128" in scope
