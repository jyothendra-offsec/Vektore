"""Attack-path engine: graph edges, weighted path-finding, ranking, storage, API, page."""

from collections.abc import Iterator
from pathlib import Path

import pytest
from fastapi.testclient import TestClient
from sqlalchemy.orm import Session

from vektore.app import create_app
from vektore.config import Settings
from vektore.paths.compute import compute_paths
from vektore.paths.service import ordered_paths, refresh_paths
from vektore.storage.evidence import EvidenceStore
from vektore.storage.models import (
    Account,
    AccountKind,
    AttackPath,
    Credential,
    CredentialValidation,
    CveCandidate,
    CveConfidence,
    Domain,
    EntityType,
    Fact,
    Host,
    SecretType,
)
from vektore.storage.registry import create_engagement, get_engine, reset_engine_cache


def _seed(data_dir: Path, *, with_cve: bool = True) -> None:
    """alice holds a cred on host1 (admin); host1 yields bob; bob reaches a DC. Plus a CVE host."""
    create_engagement(data_dir, "lab", "Lab", ["198.51.100.0/24", "203.0.113.0/24", "corp.example"])
    with Session(get_engine(data_dir, "lab")) as session, session.begin():
        store = EvidenceStore(data_dir / "lab")
        ev = store.save(session, b"seed", "seed.xml", "application/xml")
        domain = Domain(name="corp.example", netbios="CORP")
        host1 = Host(ip="198.51.100.10")
        host2 = Host(ip="198.51.100.20")
        host3 = Host(ip="203.0.113.5")
        session.add_all([domain, host1, host2, host3])
        session.flush()

        cred_a = Credential(
            username="alice",
            domain_name="corp.example",
            secret_type=SecretType.NTLM,
            secret="a" * 32,
        )
        session.add(cred_a)
        session.flush()
        session.add(CredentialValidation(credential_id=cred_a.id, host_id=host1.id))

        session.add(
            Fact(
                entity_type=EntityType.HOST,
                entity_id=host1.id,
                key="smb.admin_access",
                value=True,
                evidence_id=ev.id,
            )
        )
        session.add(
            Fact(
                entity_type=EntityType.HOST,
                entity_id=host2.id,
                key="ad.is_dc",
                value=True,
                evidence_id=ev.id,
            )
        )

        bob_account = Account(
            domain_id=domain.id, name="bob", kind=AccountKind.USER, host_id=host1.id
        )
        session.add(bob_account)
        session.flush()
        cred_b = Credential(
            username="bob",
            domain_name="corp.example",
            secret_type=SecretType.PASSWORD,
            secret="Summer2026!",
            account_id=bob_account.id,
        )
        session.add(cred_b)
        session.flush()
        session.add(CredentialValidation(credential_id=cred_b.id, host_id=host2.id))

        if with_cve:
            session.add(
                CveCandidate(
                    cve_id="CVE-2021-41773",
                    confidence=CveConfidence.CONFIRMED,
                    host_id=host3.id,
                    evidence_id=ev.id,
                )
            )
        session.flush()
        refresh_paths(session)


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


def test_compute_paths_reaches_dc(data_dir: Path) -> None:
    with Session(get_engine(data_dir, "lab")) as session:
        paths = compute_paths(session)
    dc_paths = [p for p in paths if p.target_kind == "dc"]
    assert dc_paths, "a path to the domain controller should exist"
    dc = dc_paths[0]
    assert dc.reaches_dc is True
    assert dc.reaches_admin is True  # the route passes through the admin host
    assert dc.target_label == "198.51.100.20"
    edge_types = [s["edge_type"] for s in dc.steps]
    assert edge_types == ["known_credential", "validates_on", "looted_from_host", "validates_on"]
    assert dc.steps[-1]["to_label"] == "198.51.100.20"


def test_shortest_path_ranks_first(data_dir: Path) -> None:
    with Session(get_engine(data_dir, "lab")) as session:
        paths = compute_paths(session)
    # The one-hop CVE foothold (host3) is the fewest-hops path, so it ranks first.
    assert paths[0].length == 1
    assert paths[0].target_kind == "cve"
    assert paths[0].steps[0]["edge_type"] == "exploit_cve"
    assert paths[0].steps[0]["confidence"] == "confirmed"


def test_weighted_admin_path_is_cheaper_than_dc(data_dir: Path) -> None:
    with Session(get_engine(data_dir, "lab")) as session:
        paths = compute_paths(session)
    admin = next(p for p in paths if p.target_kind == "admin")
    dc = next(p for p in paths if p.target_kind == "dc")
    assert admin.length < dc.length
    assert admin.weight < dc.weight


def test_lateral_only_excludes_cve(data_dir: Path) -> None:
    with Session(get_engine(data_dir, "lab")) as session:
        lateral = compute_paths(session, lateral_only=True)
    assert lateral, "credential pivots should still produce lateral paths"
    for p in lateral:
        assert p.kind == "lateral"
        assert all(s["edge_type"] != "exploit_cve" for s in p.steps)
    # The CVE-only host (203.0.113.5) is unreachable by credentials alone.
    assert all(p.target_label != "203.0.113.5" for p in lateral)


def test_no_paths_when_empty(tmp_path: Path) -> None:
    reset_engine_cache()
    d = tmp_path / "data"
    create_engagement(d, "bare", "Bare", ["10.0.0.0/24"])
    with Session(get_engine(d, "bare")) as session:
        assert compute_paths(session) == []


def test_refresh_paths_stores_rows(data_dir: Path) -> None:
    with Session(get_engine(data_dir, "lab")) as session:
        rows = ordered_paths(session)
    assert rows, "paths should be stored"
    assert all(isinstance(r, AttackPath) for r in rows)
    assert rows[0].length <= rows[-1].length  # ordered fewest hops first


def test_paths_api(client: TestClient) -> None:
    resp = client.get("/api/engagements/lab/paths")
    assert resp.status_code == 200
    data = resp.json()
    assert any(p["target_kind"] == "dc" and p["reaches_dc"] for p in data)
    assert all("steps" in p and "weight" in p for p in data)


def test_paths_page(client: TestClient) -> None:
    html = client.get("/engagements/lab/paths").text
    assert "Attack paths" in html
    assert "198.51.100.20" in html  # the DC target appears
    assert "Domain controller" in html
