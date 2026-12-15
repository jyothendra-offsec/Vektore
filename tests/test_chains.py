"""Credential pivot chains: computation, flags, storage, JSON API, and the page."""

from collections.abc import Iterator
from pathlib import Path

import pytest
from fastapi.testclient import TestClient
from sqlalchemy.orm import Session

from pentest_state.app import create_app
from pentest_state.config import Settings
from pentest_state.services.chains import compute_chains, refresh_chains
from pentest_state.storage.evidence import EvidenceStore
from pentest_state.storage.models import (
    Account,
    AccountKind,
    Chain,
    Credential,
    CredentialValidation,
    Domain,
    EntityType,
    Fact,
    Host,
    SecretType,
)
from pentest_state.storage.registry import create_engagement, get_engine, reset_engine_cache


def _seed(data_dir: Path, *, with_pivot: bool = True) -> None:
    """A two-hop pivot: alice works on host1 (admin), host1 yields bob, bob works on a DC."""
    create_engagement(data_dir, "lab", "Lab", ["198.51.100.0/24", "corp.example"])
    with Session(get_engine(data_dir, "lab")) as session, session.begin():
        store = EvidenceStore(data_dir / "lab")
        ev = store.save(session, b"seed", "seed.xml", "application/xml")
        domain = Domain(name="corp.example", netbios="CORP")
        host1 = Host(ip="198.51.100.10")
        host2 = Host(ip="198.51.100.20")
        session.add_all([domain, host1, host2])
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

        # host1 grants admin, so the chain through it is flagged admin.
        session.add(
            Fact(
                entity_type=EntityType.HOST,
                entity_id=host1.id,
                key="smb.admin_access",
                value=True,
                evidence_id=ev.id,
            )
        )
        # host2 is a domain controller, so any chain reaching it is flagged DC.
        session.add(
            Fact(
                entity_type=EntityType.HOST,
                entity_id=host2.id,
                key="ad.is_dc",
                value=True,
                evidence_id=ev.id,
            )
        )

        if with_pivot:
            # bob is an account located on host1 (so compromising host1 reveals his credential).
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
        session.flush()
        refresh_chains(session)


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


def test_compute_chains_multi_hop(data_dir: Path) -> None:
    with Session(get_engine(data_dir, "lab")) as session:
        chains = compute_chains(session)
    # Longest first: the two-hop chain alice -> host1 -> bob -> DC.
    top = chains[0]
    assert top.length == 2
    assert top.reaches_dc is True
    assert top.reaches_admin is True
    assert [s["credential"] for s in top.path] == ["alice@corp.example", "bob@corp.example"]
    assert [s["host_ip"] for s in top.path] == ["198.51.100.10", "198.51.100.20"]
    # The final step is the domain controller.
    assert top.path[-1]["is_dc"] is True


def test_refresh_chains_stores_and_replaces(data_dir: Path) -> None:
    with Session(get_engine(data_dir, "lab")) as session, session.begin():
        count = refresh_chains(session)
    assert count >= 1
    with Session(get_engine(data_dir, "lab")) as session:
        rows = session.query(Chain).all()
        assert any(r.length == 2 and r.reaches_dc for r in rows)
    # Recomputing replaces rather than appends.
    with Session(get_engine(data_dir, "lab")) as session, session.begin():
        refresh_chains(session)
    with Session(get_engine(data_dir, "lab")) as session:
        assert session.query(Chain).count() == count


def test_chains_empty(tmp_path: Path) -> None:
    reset_engine_cache()
    d = tmp_path / "data"
    _seed(d, with_pivot=False)
    with Session(get_engine(d, "lab")) as session:
        chains = compute_chains(session)
    # alice still works on host1, so there is a one-hop chain, but it does not pivot.
    assert all(c.length == 1 for c in chains)
    assert not any(len(c.path) > 1 for c in chains)


def test_chains_api(client: TestClient) -> None:
    rows = client.get("/api/engagements/lab/chains").json()
    assert rows and rows[0]["length"] == 2
    assert rows[0]["reaches_dc"] is True
    assert rows[0]["path"][0]["credential"] == "alice@corp.example"


def test_chains_page_renders(client: TestClient) -> None:
    html = client.get("/engagements/lab/chains").text
    assert "Credential pivot chains" in html
    assert "alice@corp.example" in html
