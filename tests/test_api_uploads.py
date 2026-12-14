import hashlib
from collections.abc import Iterator
from pathlib import Path

import pytest
from fastapi.testclient import TestClient

from pentest_state.app import create_app
from pentest_state.config import Settings
from pentest_state.parsers import register_parser
from pentest_state.parsers.base import FactRecord, HostRecord, HostRef, Record
from pentest_state.storage.registry import reset_engine_cache


class FailingParser:
    """Test-only parser that always fails after yielding one record."""

    name = "failing"

    def detect(self, filename: str, head: bytes) -> bool:
        return False

    def parse(self, path: Path) -> Iterator[Record]:
        yield HostRecord(ip="10.0.0.250", locator="line 1")
        raise ValueError("always fails")


class LineParser:
    """Test-only parser: each line is an IP; a line 'bad' raises."""

    name = "lines"

    def detect(self, filename: str, head: bytes) -> bool:
        return head.startswith(b"LINES\n")

    def parse(self, path: Path) -> Iterator[Record]:
        for number, line in enumerate(path.read_text().splitlines()[1:], start=2):
            if line == "bad":
                raise ValueError("bad line")
            yield HostRecord(ip=line, locator=f"line {number}")
            yield FactRecord(
                entity=HostRef(ip=line), key="seen", value=True, locator=f"line {number}"
            )


class SmallCapParser(LineParser):
    """Like LineParser but declares its own, smaller size limit."""

    name = "small"
    max_bytes = 16

    def detect(self, filename: str, head: bytes) -> bool:
        return head.startswith(b"SMALL\n")

    def parse(self, path: Path) -> Iterator[Record]:
        for number, line in enumerate(path.read_text().splitlines()[1:], start=2):
            yield HostRecord(ip=line, locator=f"line {number}")


@pytest.fixture
def data_dir(tmp_path: Path) -> Path:
    return tmp_path / "data"


@pytest.fixture
def client(data_dir: Path) -> Iterator[TestClient]:
    reset_engine_cache()
    settings = Settings(data_dir=data_dir, max_upload_bytes=64)
    with (
        register_parser(LineParser()),
        register_parser(FailingParser()),
        register_parser(SmallCapParser()),
    ):
        client = TestClient(create_app(settings), base_url="http://localhost")
        client.post(
            "/api/engagements", json={"slug": "acme", "name": "ACME", "scope": ["10.0.0.0/24"]}
        )
        yield client


def upload(client: TestClient, content: bytes, filename: str = "scan.txt", **form: str):  # noqa: ANN201
    return client.post(
        "/api/engagements/acme/uploads",
        files={"file": (filename, content, "text/plain")},
        data=form,
    )


def test_upload_detects_parser_stores_evidence_and_ingests(
    client: TestClient, data_dir: Path
) -> None:
    content = b"LINES\n10.0.0.5\n10.0.0.6\n"
    response = upload(client, content)
    assert response.status_code == 201, response.text
    body = response.json()
    assert body["parser"] == "lines"
    assert body["evidence"]["sha256"] == hashlib.sha256(content).hexdigest()
    assert body["summary"]["hosts_created"] == 2
    assert body["summary"]["facts"] == 2
    assert (data_dir / "acme" / "evidence" / body["evidence"]["sha256"]).read_bytes() == content


def test_upload_ignores_filename_for_paths(client: TestClient, data_dir: Path) -> None:
    response = upload(client, b"LINES\n10.0.0.5\n", filename="../../escape.txt")
    assert response.status_code == 201
    assert response.json()["evidence"]["original_filename"] == "../../escape.txt"
    assert not (data_dir / "escape.txt").exists()
    assert not (tmp_parent(data_dir) / "escape.txt").exists()
    assert [p.name for p in (data_dir / "acme" / "evidence").iterdir()] == [
        response.json()["evidence"]["sha256"]
    ]


def tmp_parent(path: Path) -> Path:
    return path.parent


def test_upload_too_large_is_413(client: TestClient) -> None:
    response = upload(client, b"LINES\n" + b"10.0.0.5\n" * 20)
    assert response.status_code == 413


def test_parser_specific_cap_applies(client: TestClient) -> None:
    assert upload(client, b"SMALL\n10.0.0.5\n").status_code == 201
    assert upload(client, b"SMALL\n10.0.0.5\n10.0.0.6\n").status_code == 413
    assert upload(client, b"SMALL\n10.0.0.5\n10.0.0.6\n", parser="small").status_code == 413


def test_upload_unknown_format_is_415(client: TestClient) -> None:
    response = upload(client, b"what is this")
    assert response.status_code == 415


def test_explicit_parser_name_overrides_detection(client: TestClient) -> None:
    response = upload(client, b"LINES\n10.0.0.7\n", parser="lines")
    assert response.status_code == 201
    assert upload(client, b"LINES\n10.0.0.7\n", parser="nope").status_code == 415


def test_parse_error_is_422_and_leaves_no_evidence(client: TestClient, data_dir: Path) -> None:
    response = upload(client, b"LINES\n10.0.0.5\nbad\n")
    assert response.status_code == 422
    assert list((data_dir / "acme" / "evidence").iterdir()) == []
    assert client.get("/api/engagements/acme/uploads").json() == []


def test_mid_parse_failure_leaves_database_unchanged(client: TestClient, data_dir: Path) -> None:
    upload(client, b"LINES\n10.0.0.1\n")
    before = table_counts(data_dir)
    response = upload(client, b"LINES\n10.0.0.5\n10.0.0.6\nbad\n")
    assert response.status_code == 422
    assert table_counts(data_dir) == before
    assert before["hosts"] == 1


def test_failed_parse_keeps_file_still_referenced_by_evidence(
    client: TestClient, data_dir: Path
) -> None:
    content = b"LINES\n10.0.0.1\n"
    first = upload(client, content)
    assert first.status_code == 201
    sha = first.json()["evidence"]["sha256"]
    response = upload(client, content, parser="failing")
    assert response.status_code == 422
    assert (data_dir / "acme" / "evidence" / sha).read_bytes() == content
    assert len(client.get("/api/engagements/acme/uploads").json()) == 1
    assert table_counts(data_dir)["hosts"] == 1


def table_counts(data_dir: Path) -> dict[str, int]:
    from sqlalchemy import text

    from pentest_state.storage.registry import get_engine

    tables = ["hosts", "services", "facts", "evidence", "quarantine", "attempts"]
    with get_engine(data_dir, "acme").connect() as conn:
        return {t: conn.execute(text(f"SELECT count(*) FROM {t}")).scalar() for t in tables}  # noqa: S608


def test_out_of_scope_rows_reported(client: TestClient) -> None:
    response = upload(client, b"LINES\n10.0.0.5\n203.0.113.1\n")
    assert response.status_code == 201
    assert response.json()["summary"]["quarantined"] == 2


def test_upload_to_unknown_engagement_404(client: TestClient) -> None:
    response = client.post(
        "/api/engagements/nope/uploads", files={"file": ("f", b"LINES\n", "text/plain")}
    )
    assert response.status_code == 404


def test_list_uploads(client: TestClient) -> None:
    upload(client, b"LINES\n10.0.0.5\n")
    listed = client.get("/api/engagements/acme/uploads").json()
    assert len(listed) == 1
    assert listed[0]["parser_name"] == "lines"
    assert listed[0]["original_filename"] == "scan.txt"
