from fastapi import FastAPI
from fastapi.testclient import TestClient

from pentest_state.app import create_app


def make_client() -> TestClient:
    app: FastAPI = create_app()

    @app.post("/echo")
    def echo() -> dict[str, str]:
        return {"ok": "yes"}

    return TestClient(app, base_url="http://localhost")


def test_post_without_origin_passes() -> None:
    response = make_client().post("/echo")
    assert response.status_code == 200


def test_post_with_allowed_origin_passes() -> None:
    response = make_client().post("/echo", headers={"Origin": "http://localhost:8000"})
    assert response.status_code == 200


def test_post_with_foreign_origin_is_forbidden() -> None:
    response = make_client().post("/echo", headers={"Origin": "http://evil.example"})
    assert response.status_code == 403


def test_post_with_malformed_origin_is_forbidden() -> None:
    response = make_client().post("/echo", headers={"Origin": "not a url"})
    assert response.status_code == 403


def test_get_with_foreign_origin_passes() -> None:
    response = make_client().get("/healthz", headers={"Origin": "http://evil.example"})
    assert response.status_code == 200
