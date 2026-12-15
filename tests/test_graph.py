"""Engagement graph: builder, JSON API, node detail, and the full-page view."""

from collections.abc import Iterator
from pathlib import Path

import pytest
from fastapi.testclient import TestClient
from sqlalchemy import select
from sqlalchemy.orm import Session

from pentest_state.app import create_app
from pentest_state.config import Settings
from pentest_state.services.graph import build_graph, entity_detail
from pentest_state.storage.evidence import EvidenceStore
from pentest_state.storage.models import (
    Account,
    AccountKind,
    Attempt,
    AttemptResult,
    AttemptSource,
    Credential,
    CredentialValidation,
    CveCandidate,
    CveConfidence,
    Domain,
    EntityType,
    Fact,
    Host,
    SecretType,
    Service,
)
from pentest_state.storage.registry import create_engagement, get_engine, reset_engine_cache


def _seed(data_dir: Path) -> None:
    create_engagement(data_dir, "lab", "Lab", ["198.51.100.0/24", "corp.example"])
    with Session(get_engine(data_dir, "lab")) as session, session.begin():
        store = EvidenceStore(data_dir / "lab")
        ev = store.save(session, b"seed", "seed.xml", "application/xml")
        domain = Domain(name="corp.example", netbios="CORP")
        session.add(domain)
        host = Host(ip="198.51.100.10")
        session.add_all([domain, host])
        session.flush()
        service = Service(host_id=host.id, port=445, proto="tcp", state="open", name="microsoft-ds")
        session.add(service)
        account = Account(domain_id=domain.id, name="alice", kind=AccountKind.USER, host_id=host.id)
        session.add(account)
        session.flush()
        cred = Credential(
            username="alice",
            domain_name="corp.example",
            secret_type=SecretType.NTLM,
            secret="a" * 32,
            account_id=account.id,
        )
        session.add(cred)
        session.flush()
        session.add(CredentialValidation(credential_id=cred.id, host_id=host.id))
        session.add(
            Fact(
                entity_type=EntityType.HOST,
                entity_id=host.id,
                key="ad.domain",
                value="corp.example",
                evidence_id=ev.id,
            )
        )
        session.add(
            Fact(
                entity_type=EntityType.HOST,
                entity_id=host.id,
                key="smb.admin_access",
                value=True,
                evidence_id=ev.id,
            )
        )
        session.add(
            CveCandidate(
                cve_id="CVE-2021-41773",
                host_id=host.id,
                service_id=service.id,
                confidence=CveConfidence.MEDIUM,
                kev=True,
                exploit=False,
            )
        )
        # A bare failed attempt → a failed-status credential node with no validation.
        session.add(
            Attempt(
                tool="netexec",
                target="198.51.100.10",
                technique="smb",
                result=AttemptResult.FAIL,
                source=AttemptSource.PARSED,
                username="bob",
                domain_name="corp.example",
            )
        )
        session.add(
            Credential(username="bob", domain_name="corp.example", secret_type=SecretType.PASSWORD)
        )


@pytest.fixture
def data_dir(tmp_path: Path) -> Path:
    reset_engine_cache()
    d = tmp_path / "data"
    _seed(d)
    return d


@pytest.fixture
def client(data_dir: Path) -> Iterator[TestClient]:
    with TestClient(create_app(Settings(data_dir=data_dir)), base_url="http://localhost") as c:
        yield c


def test_build_graph_nodes_and_edges(data_dir: Path) -> None:
    with Session(get_engine(data_dir, "lab")) as session:
        graph = build_graph(session)
    node_by_id = {n["data"]["id"]: n["data"] for n in graph["nodes"]}
    kinds = {n["kind"] for n in node_by_id.values()}
    assert {"host", "service", "domain", "account", "credential"} <= kinds

    host = next(d for d in node_by_id.values() if d["kind"] == "host")
    assert host["has_cve"] is True and host["has_cred"] is True

    statuses = {
        d["label"]: d.get("status") for d in node_by_id.values() if d["kind"] == "credential"
    }
    assert statuses["alice@corp.example"] == "validated"
    assert statuses["bob@corp.example"] == "failed"

    rels = {(e["data"]["source"].split(":")[0], e["data"]["rel"]) for e in graph["edges"]}
    assert ("svc", "runs-on") in rels
    assert ("cred", "valid-on") in rels
    assert ("host", "belongs-to") in rels  # ad.domain fact → domain
    # The valid-on edge is flagged admin because the host has smb.admin_access.
    assert any(e["data"].get("admin") for e in graph["edges"] if e["data"]["rel"] == "valid-on")


def test_graph_api(client: TestClient) -> None:
    graph = client.get("/api/engagements/lab/graph").json()
    assert graph["nodes"] and graph["edges"]


def test_entity_detail_host(data_dir: Path) -> None:
    with Session(get_engine(data_dir, "lab")) as session:
        host_id = session.scalars(select(Host.id)).one()
        detail = entity_detail(session, "host", host_id)
    assert detail["kind"] == "host"
    assert "445/tcp microsoft-ds" in detail["services"]
    assert "alice@corp.example" in detail["credentials"]
    assert "CVE-2021-41773" in detail["cve_candidates"]
    assert detail["facts"]["ad.domain"] == "corp.example"


def test_entity_api_and_404(client: TestClient) -> None:
    graph = client.get("/api/engagements/lab/graph").json()
    host_id = next(
        n["data"]["id"].split(":")[1] for n in graph["nodes"] if n["data"]["kind"] == "host"
    )
    ok = client.get(f"/api/engagements/lab/entity/host/{host_id}")
    assert ok.status_code == 200 and ok.json()["kind"] == "host"
    assert client.get("/api/engagements/lab/entity/host/99999").status_code == 404


def test_graph_page_renders(client: TestClient) -> None:
    html = client.get("/engagements/lab/graph").text
    assert 'data-slug="lab"' in html
    assert "/static/graph.js" in html
    assert "/static/vendor/cytoscape.min.js" in html
