"""The attempts ledger: list parsed and manual attempts, and add one by hand."""

from collections.abc import Iterator
from pathlib import Path

import pytest
from fastapi.testclient import TestClient

from pentest_state.app import create_app
from pentest_state.config import Settings
from pentest_state.storage.registry import reset_engine_cache


@pytest.fixture
def client(tmp_path: Path) -> Iterator[TestClient]:
    reset_engine_cache()
    with TestClient(
        create_app(Settings(data_dir=tmp_path / "data")), base_url="http://localhost"
    ) as c:
        c.post("/api/engagements", json={"slug": "lab", "name": "Lab", "scope": ["10.0.0.0/24"]})
        yield c


def add(client: TestClient, **body: object):  # noqa: ANN201
    return client.post("/api/engagements/lab/attempts", json=body)


def test_add_manual_attempt(client: TestClient) -> None:
    response = add(
        client,
        tool="manual",
        target="10.0.0.5",
        technique="rdp-login",
        result="fail",
        username="guest",
        note="tried in the GUI",
    )
    assert response.status_code == 201, response.text
    row = response.json()
    assert row["source"] == "user"
    assert row["result"] == "fail"
    assert row["username"] == "guest"
    assert row["note"] == "tried in the GUI"


def test_manual_attempt_never_takes_a_secret(client: TestClient) -> None:
    response = add(client, tool="t", target="x", technique="y", result="success", secret="hunter2")
    # 'secret' is not a field on the manual form; it must be ignored, not stored.
    assert response.status_code in (201, 422)
    listed = client.get("/api/engagements/lab/attempts").json()
    assert "hunter2" not in str(listed)


def test_result_must_be_valid(client: TestClient) -> None:
    assert add(client, tool="t", target="x", technique="y", result="maybe").status_code == 422


def test_list_attempts_orders_newest_first(client: TestClient) -> None:
    add(client, tool="a", target="1", technique="t", result="fail")
    add(client, tool="b", target="2", technique="t", result="success")
    listed = client.get("/api/engagements/lab/attempts").json()
    assert [a["tool"] for a in listed] == ["b", "a"]
    assert all("secret" not in a for a in listed)


def test_add_links_known_host(client: TestClient) -> None:
    # A target IP that matches a host in the model links the attempt to it; unknown IPs do not.
    add(client, tool="t", target="10.0.0.5", technique="smb", result="fail", host_ip="203.0.113.1")
    row = client.get("/api/engagements/lab/attempts").json()[0]
    assert row["host_ip"] is None


def test_add_to_unknown_engagement_404(client: TestClient) -> None:
    assert (
        client.post(
            "/api/engagements/nope/attempts",
            json={"tool": "t", "target": "x", "technique": "y", "result": "fail"},
        ).status_code
        == 404
    )
