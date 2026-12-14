"""Waivers set a finding aside with a reason; the audit log records it and the report drops it."""

from collections.abc import Iterator
from pathlib import Path

import pytest
from fastapi.testclient import TestClient
from sqlalchemy import select
from sqlalchemy.orm import Session

from pentest_state.app import create_app
from pentest_state.config import Settings
from pentest_state.storage.models import AuditLog
from pentest_state.storage.registry import get_engine, reset_engine_cache

FIXTURES = Path(__file__).parent / "fixtures" / "third_party" / "python-libnmap"
DIONAEA = FIXTURES / "dionaea_scan.xml"


@pytest.fixture
def client(tmp_path: Path) -> Iterator[TestClient]:
    reset_engine_cache()
    data_dir = tmp_path / "data"
    with TestClient(create_app(Settings(data_dir=data_dir)), base_url="http://localhost") as c:
        c.post("/api/engagements", json={"slug": "lab", "name": "Lab", "scope": ["172.28.0.0/16"]})
        with DIONAEA.open("rb") as fh:
            c.post(
                "/api/engagements/lab/uploads",
                files={"file": (DIONAEA.name, fh, "application/xml")},
            )
        c._data_dir = data_dir  # type: ignore[attr-defined]
        yield c


def signing_finding(client: TestClient) -> dict:
    findings = client.get("/api/engagements/lab/findings").json()
    return next(f for f in findings if f["rule_id"] == "smb-signing-disabled")


def test_waive_marks_finding_and_records_audit(client: TestClient) -> None:
    finding = signing_finding(client)
    assert finding["waived"] is False
    body = {
        "rule_id": finding["rule_id"],
        "entity_type": finding["entity_type"],
        "entity_ref": str(finding["entity_id"]),
        "status": "not_applicable",
        "reason": "host is a decommissioned honeypot, out of scope for the report",
    }
    response = client.post("/api/engagements/lab/waivers", json=body)
    assert response.status_code == 201, response.text

    after = signing_finding(client)
    assert after["waived"] is True
    assert after["waiver"]["status"] == "not_applicable"
    assert "honeypot" in after["waiver"]["reason"]

    with Session(get_engine(client._data_dir, "lab")) as s:  # type: ignore[attr-defined]
        audit = s.scalars(select(AuditLog).where(AuditLog.action == "finding.waive")).all()
        assert len(audit) == 1
        assert audit[0].detail["rule_id"] == "smb-signing-disabled"


def test_waive_requires_a_reason(client: TestClient) -> None:
    finding = signing_finding(client)
    body = {
        "rule_id": finding["rule_id"],
        "entity_type": finding["entity_type"],
        "entity_ref": str(finding["entity_id"]),
        "status": "done_elsewhere",
        "reason": "",
    }
    assert client.post("/api/engagements/lab/waivers", json=body).status_code == 422


def test_bad_status_rejected(client: TestClient) -> None:
    finding = signing_finding(client)
    body = {
        "rule_id": finding["rule_id"],
        "entity_type": finding["entity_type"],
        "entity_ref": str(finding["entity_id"]),
        "status": "wontfix",
        "reason": "x",
    }
    assert client.post("/api/engagements/lab/waivers", json=body).status_code == 422


def test_list_and_remove_waiver(client: TestClient) -> None:
    finding = signing_finding(client)
    body = {
        "rule_id": finding["rule_id"],
        "entity_type": finding["entity_type"],
        "entity_ref": str(finding["entity_id"]),
        "status": "done_elsewhere",
        "reason": "fixed during the test, retest pending",
    }
    waiver_id = client.post("/api/engagements/lab/waivers", json=body).json()["id"]
    listed = client.get("/api/engagements/lab/waivers").json()
    assert [w["id"] for w in listed] == [waiver_id]

    assert client.delete(f"/api/engagements/lab/waivers/{waiver_id}").status_code == 200
    assert client.get("/api/engagements/lab/waivers").json() == []
    assert signing_finding(client)["waived"] is False
    with Session(get_engine(client._data_dir, "lab")) as s:  # type: ignore[attr-defined]
        actions = {a.action for a in s.scalars(select(AuditLog))}
        assert "finding.unwaive" in actions
