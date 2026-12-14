from pathlib import Path

import pytest
from fastapi.testclient import TestClient

from pentest_state.app import create_app
from pentest_state.config import Settings
from pentest_state.storage.registry import reset_engine_cache


@pytest.fixture
def client(tmp_path: Path) -> TestClient:
    reset_engine_cache()
    settings = Settings(data_dir=tmp_path / "data")
    return TestClient(create_app(settings), base_url="http://localhost")


def test_create_and_list_engagements(client: TestClient) -> None:
    body = {"slug": "acme", "name": "ACME Corp", "scope": ["10.0.0.0/24", "corp.example"]}
    response = client.post("/api/engagements", json=body)
    assert response.status_code == 201, response.text
    data = response.json()
    assert data["slug"] == "acme"
    assert data["scope"] == [
        {"kind": "cidr", "value": "10.0.0.0/24"},
        {"kind": "domain", "value": "corp.example"},
    ]
    assert data["created_at"].endswith("Z") or data["created_at"].endswith("+00:00")
    assert client.get("/api/engagements").json()[0]["slug"] == "acme"
    assert client.get("/api/engagements/acme").json()["name"] == "ACME Corp"


def test_duplicate_slug_conflicts(client: TestClient) -> None:
    body = {"slug": "acme", "name": "ACME", "scope": ["10.0.0.0/8"]}
    assert client.post("/api/engagements", json=body).status_code == 201
    assert client.post("/api/engagements", json=body).status_code == 409


@pytest.mark.parametrize("slug", ["Acme", "a/b", "../x", "", "x" * 65])
def test_bad_slug_rejected(client: TestClient, slug: str) -> None:
    response = client.post(
        "/api/engagements", json={"slug": slug, "name": "n", "scope": ["10.0.0.0/8"]}
    )
    assert response.status_code == 422


@pytest.mark.parametrize("scope", [[], [""], ["  "]])
def test_empty_scope_rejected(client: TestClient, scope: list[str]) -> None:
    response = client.post("/api/engagements", json={"slug": "acme", "name": "n", "scope": scope})
    assert response.status_code == 422
    assert client.get("/api/engagements").json() == []


def test_unknown_engagement_404(client: TestClient) -> None:
    assert client.get("/api/engagements/nope").status_code == 404
    assert client.get("/api/engagements/../x").status_code in (404, 422)
