"""Credentials are masked everywhere; revealing one is a POST that leaves an audit row."""

from collections.abc import Iterator
from pathlib import Path

import pytest
from fastapi.testclient import TestClient
from sqlalchemy import select
from sqlalchemy.orm import Session

from pentest_state.app import create_app
from pentest_state.config import Settings
from pentest_state.parsers import register_parser
from pentest_state.parsers.base import CredentialRecord, Record
from pentest_state.storage.models import AuditLog
from pentest_state.storage.registry import get_engine, reset_engine_cache

SECRET = "Winter2026!"
HASH = "aad3b435b51404eeaad3b435b51404ee:8846f7eaee8fb117ad06bdd830b7586c"


class CredParser:
    """Test-only parser: emits two credentials, one password and one NTLM hash."""

    name = "creds"

    def detect(self, filename: str, head: bytes) -> bool:
        return head.startswith(b"CREDS\n")

    def parse(self, path: Path) -> Iterator[Record]:
        yield CredentialRecord(
            username="j.doe",
            domain="corp.example",
            secret_type="password",
            secret=SECRET,
            locator="line 2",
        )
        yield CredentialRecord(
            username="svc_sql",
            domain="corp.example",
            secret_type="ntlm",
            secret=HASH,
            locator="line 3",
        )
        yield CredentialRecord(
            username="guest", domain=None, secret_type="none", secret=None, locator="line 4"
        )


@pytest.fixture
def data_dir(tmp_path: Path) -> Path:
    return tmp_path / "data"


@pytest.fixture
def client(data_dir: Path) -> Iterator[TestClient]:
    reset_engine_cache()
    with register_parser(CredParser()):
        client = TestClient(create_app(Settings(data_dir=data_dir)), base_url="http://localhost")
        client.post(
            "/api/engagements", json={"slug": "acme", "name": "ACME", "scope": ["corp.example"]}
        )
        response = client.post(
            "/api/engagements/acme/uploads", files={"file": ("c.txt", b"CREDS\n", "text/plain")}
        )
        assert response.status_code == 201, response.text
        yield client


def test_list_never_contains_secrets(client: TestClient) -> None:
    response = client.get("/api/engagements/acme/credentials")
    assert response.status_code == 200
    assert SECRET not in response.text
    assert HASH not in response.text
    rows = {r["username"]: r for r in response.json()}
    assert rows["j.doe"]["secret_masked"] == "••••••••"
    assert rows["j.doe"]["has_secret"] is True
    assert rows["svc_sql"]["secret_type"] == "ntlm"
    assert rows["guest"]["secret_masked"] is None
    assert rows["guest"]["has_secret"] is False
    assert "secret" not in rows["j.doe"]


def test_query_parameter_does_not_reveal(client: TestClient) -> None:
    response = client.get("/api/engagements/acme/credentials?reveal=1&reveal=true")
    assert SECRET not in response.text


def test_reveal_is_a_post_with_an_audit_row(client: TestClient, data_dir: Path) -> None:
    listed = {r["username"]: r for r in client.get("/api/engagements/acme/credentials").json()}
    cred_id = listed["j.doe"]["id"]

    assert client.get(f"/api/engagements/acme/credentials/{cred_id}/reveal").status_code == 405

    response = client.post(f"/api/engagements/acme/credentials/{cred_id}/reveal")
    assert response.status_code == 200, response.text
    body = response.json()
    assert body["secret"] == SECRET
    assert body["username"] == "j.doe"

    client.post(f"/api/engagements/acme/credentials/{cred_id}/reveal")
    with Session(get_engine(data_dir, "acme")) as session:
        rows = session.scalars(select(AuditLog).order_by(AuditLog.id)).all()
    assert [r.action for r in rows] == ["credential.reveal", "credential.reveal"]
    assert rows[0].entity_type.value == "credential"
    assert rows[0].entity_id == cred_id
    assert rows[0].detail == {
        "username": "j.doe",
        "domain": "corp.example",
        "secret_type": "password",
    }
    assert SECRET not in str(rows[0].detail)
    assert rows[0].created_at is not None

    audit = client.get("/api/engagements/acme/audit").json()
    assert len(audit) == 2
    assert audit[0]["action"] == "credential.reveal"
    assert SECRET not in str(audit)


def test_reveal_unknown_credential_404(client: TestClient) -> None:
    assert client.post("/api/engagements/acme/credentials/999/reveal").status_code == 404


def test_reveal_with_foreign_origin_is_forbidden(client: TestClient) -> None:
    cred_id = client.get("/api/engagements/acme/credentials").json()[0]["id"]
    response = client.post(
        f"/api/engagements/acme/credentials/{cred_id}/reveal",
        headers={"Origin": "http://evil.example"},
    )
    assert response.status_code == 403
    assert client.get("/api/engagements/acme/audit").json() == []
