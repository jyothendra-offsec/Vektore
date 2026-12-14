import hashlib
from pathlib import Path

import pytest
from sqlalchemy.orm import Session

from pentest_state.storage.evidence import EvidenceStore, InvalidDigestError
from pentest_state.storage.models import Evidence
from pentest_state.storage.registry import create_engagement, get_engine, reset_engine_cache


@pytest.fixture
def store(tmp_path: Path) -> EvidenceStore:
    reset_engine_cache()
    create_engagement(tmp_path, "acme", "ACME", ["10.0.0.0/8"])
    return EvidenceStore(tmp_path / "acme")


@pytest.fixture
def session(tmp_path: Path, store: EvidenceStore) -> Session:
    return Session(get_engine(tmp_path, "acme"))


def test_save_writes_file_named_by_sha256(store: EvidenceStore, session: Session) -> None:
    raw = b"<nmaprun/>"
    with session.begin():
        ev = store.save(session, raw, "scan.xml", "application/xml")
    digest = hashlib.sha256(raw).hexdigest()
    assert ev.sha256 == digest
    assert ev.original_filename == "scan.xml"
    assert ev.size == len(raw)
    assert (store.evidence_dir / digest).read_bytes() == raw


def test_save_dedupes_by_content(store: EvidenceStore, session: Session) -> None:
    raw = b"same bytes"
    with session.begin():
        first = store.save(session, raw, "a.txt", "text/plain")
        second = store.save(session, raw, "b.txt", "text/plain")
    assert first.id == second.id
    assert session.query(Evidence).count() == 1
    assert len(list(store.evidence_dir.iterdir())) == 1


def test_filename_never_becomes_a_path(store: EvidenceStore, session: Session) -> None:
    hostile = "../../outside.txt"
    with session.begin():
        ev = store.save(session, b"x", hostile, None)
    assert ev.original_filename == hostile
    assert not (store.root.parent / "outside.txt").exists()
    assert set(p.name for p in store.evidence_dir.iterdir()) == {ev.sha256}


def test_read_returns_bytes(store: EvidenceStore, session: Session) -> None:
    with session.begin():
        ev = store.save(session, b"payload", "p.bin", None)
    assert store.read(ev.sha256) == b"payload"


@pytest.mark.parametrize("digest", ["", "abc", "../x", "A" * 64, "g" * 64])
def test_read_rejects_bad_digest(store: EvidenceStore, digest: str) -> None:
    with pytest.raises(InvalidDigestError):
        store.path_for(digest)
