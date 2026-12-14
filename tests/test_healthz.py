from fastapi.testclient import TestClient

from pentest_state.app import create_app


def test_healthz_returns_ok() -> None:
    client = TestClient(create_app(), base_url="http://localhost")
    response = client.get("/healthz")
    assert response.status_code == 200
    assert response.json() == {"status": "ok"}


def test_unknown_host_header_is_rejected() -> None:
    client = TestClient(create_app(), base_url="http://evil.example")
    response = client.get("/healthz")
    assert response.status_code == 400
