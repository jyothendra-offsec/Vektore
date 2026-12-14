"""End to end: upload a real nmap file through the API."""

from collections.abc import Iterator
from pathlib import Path

import pytest
from fastapi.testclient import TestClient
from sqlalchemy import select
from sqlalchemy.orm import Session

from pentest_state.app import create_app
from pentest_state.config import Settings
from pentest_state.storage.models import EntityType, Fact, Host, Quarantine, Service
from pentest_state.storage.queries import current_facts
from pentest_state.storage.registry import get_engine, reset_engine_cache

INCOMING = Path(__file__).resolve().parents[1] / "incoming"
DIONAEA = INCOMING / "dionaea_scan.xml"

pytestmark = pytest.mark.skipif(not DIONAEA.exists(), reason="real nmap samples not present")


@pytest.fixture
def data_dir(tmp_path: Path) -> Path:
    return tmp_path / "data"


@pytest.fixture
def client(data_dir: Path) -> Iterator[TestClient]:
    reset_engine_cache()
    with TestClient(create_app(Settings(data_dir=data_dir)), base_url="http://localhost") as c:
        yield c


def upload(client: TestClient, slug: str, path: Path):  # noqa: ANN201
    with path.open("rb") as fh:
        return client.post(
            f"/api/engagements/{slug}/uploads", files={"file": (path.name, fh, "application/xml")}
        )


def test_upload_dionaea_in_scope(client: TestClient, data_dir: Path) -> None:
    client.post("/api/engagements", json={"slug": "lab", "name": "Lab", "scope": ["172.28.0.0/16"]})
    response = upload(client, "lab", DIONAEA)
    assert response.status_code == 201, response.text
    body = response.json()
    assert body["parser"] == "nmap-xml"
    assert body["summary"]["hosts_created"] == 1
    assert body["summary"]["services"] == 16
    assert body["summary"]["quarantined"] == 0
    assert body["summary"]["facts"] > 20

    with Session(get_engine(data_dir, "lab")) as session:
        host = session.scalars(select(Host)).one()
        assert host.ip == "172.28.1.3"
        assert sorted(a.name for a in host.aliases) == [
            "dionaea",
            "dionaea.libnmap-testing_testing_net",
        ]
        assert session.query(Service).filter_by(state="open").count() == 16
        current = current_facts(session, EntityType.HOST, host.id)
        assert current["smb.signing"].value is False
        assert current["smb.signing"].evidence.sha256 == body["evidence"]["sha256"]
        assert all(f.observed_at.year == 2020 for f in session.scalars(select(Fact)))


def test_upload_dionaea_out_of_scope_is_quarantined(client: TestClient, data_dir: Path) -> None:
    client.post("/api/engagements", json={"slug": "lab", "name": "Lab", "scope": ["10.0.0.0/8"]})
    response = upload(client, "lab", DIONAEA)
    assert response.status_code == 201
    summary = response.json()["summary"]
    assert summary["hosts_created"] == 0
    assert summary["quarantined"] > 16
    with Session(get_engine(data_dir, "lab")) as session:
        assert session.query(Host).count() == 0
        assert session.query(Service).count() == 0
        assert session.query(Fact).count() == 0
        reasons = {q.reason for q in session.scalars(select(Quarantine))}
        assert reasons == {"host 172.28.1.3 outside scope"}


def test_reupload_same_file_changes_nothing(client: TestClient, data_dir: Path) -> None:
    client.post("/api/engagements", json={"slug": "lab", "name": "Lab", "scope": ["172.28.0.0/16"]})
    first = upload(client, "lab", DIONAEA).json()["summary"]
    second = upload(client, "lab", DIONAEA).json()["summary"]
    assert second["hosts_created"] == 0
    assert second["facts"] == 0
    with Session(get_engine(data_dir, "lab")) as session:
        assert session.query(Fact).count() == first["facts"]
