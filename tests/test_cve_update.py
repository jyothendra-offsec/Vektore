"""The update/status operations, driven by mock HTTP responses only (no real APIs)."""

import gzip
from datetime import timedelta
from pathlib import Path

from sqlalchemy import func, select
from sqlalchemy.orm import Session

from pentest_state.cve import build, sources
from pentest_state.cve.db import (
    CveCpe,
    CveEntry,
    EpssScore,
    ExploitRef,
    KevEntry,
    SnapshotMeta,
    open_cve_db,
    utcnow,
)

FIX = Path(__file__).parent / "fixtures" / "cve"


def _fetcher(epss_text: str | None = None):
    """Return a get(url) that answers from fixtures, paging NVD one CVE at a time."""
    kev = (FIX / "kev.json").read_bytes()
    epss = gzip.compress((epss_text or (FIX / "epss.csv").read_text(encoding="utf-8")).encode())
    edb = (FIX / "exploitdb.csv").read_bytes()
    page1 = (FIX / "nvd_page1.json").read_bytes()
    page2 = (FIX / "nvd_page2.json").read_bytes()

    def get(url: str) -> bytes:
        if url == sources.KEV_URL:
            return kev
        if url == sources.EPSS_URL:
            return epss
        if url == sources.EXPLOITDB_URL:
            return edb
        if url.startswith(sources.NVD_URL):
            return page1 if "startIndex=0" in url else page2
        raise AssertionError(f"unexpected URL: {url}")

    return get


def _run(data_dir: Path, **kw) -> build.UpdateResult:
    return build.update(data_dir, get=_fetcher(**kw), nvd_page_size=1)


def test_update_populates_every_table(tmp_path):
    result = _run(tmp_path)
    assert result.counts == {"nvd": 2, "kev": 4, "epss": 8, "exploitdb": 3}

    engine = open_cve_db(tmp_path, create=False)
    with Session(engine) as session:
        assert session.scalar(select(func.count()).select_from(CveEntry)) == 2
        assert session.scalar(select(func.count()).select_from(KevEntry)) == 4
        assert session.scalar(select(func.count()).select_from(EpssScore)) == 8
        assert session.scalar(select(func.count()).select_from(ExploitRef)) == 3
        # Pagination worked: both CVEs (across two pages) are present.
        ids = set(session.scalars(select(CveEntry.cve_id)))
        assert ids == {"CVE-2021-41773", "CVE-2021-44228"}
        # The log4j range rows made it into cve_cpes.
        log4j = session.scalars(select(CveCpe).where(CveCpe.product == "log4j")).all()
        assert any(c.version_start == "2.0.1" and c.version_end == "2.3.1" for c in log4j)
    engine.dispose()


def test_update_records_snapshot_metadata(tmp_path):
    _run(tmp_path)
    engine = open_cve_db(tmp_path, create=False)
    with Session(engine) as session:
        meta = {m.source: m for m in session.scalars(select(SnapshotMeta))}
    engine.dispose()
    assert set(meta) == {"nvd", "kev", "epss", "exploitdb"}
    assert meta["epss"].snapshot_date == "2026-12-14T12:00:20Z"
    assert meta["kev"].url == sources.KEV_URL
    assert meta["nvd"].row_count == 2


def test_first_update_reports_everything_new_second_reports_none(tmp_path):
    first = _run(tmp_path)
    assert first.new_cves == 2 and first.new_kev == 4

    second = _run(tmp_path)
    assert second.new_cves == 0 and second.new_kev == 0
    # Idempotent: counts are unchanged on re-run.
    assert second.counts == first.counts


def test_update_detects_epss_score_shifts(tmp_path):
    _run(tmp_path)  # seed with the baseline scores
    shifted = (
        (FIX / "epss.csv")
        .read_text(encoding="utf-8")
        .replace("CVE-2021-41773,0.99981,0.99984", "CVE-2021-41773,0.40000,0.80000")
    )
    result = _run(tmp_path, epss_text=shifted)
    assert result.epss_shifts == 1


def test_status_reports_missing_then_fresh_then_stale(tmp_path):
    missing = build.status(tmp_path)
    assert missing.exists is False

    _run(tmp_path)
    fresh = build.status(tmp_path, now=utcnow())
    assert fresh.exists is True and fresh.any_stale is False

    later = build.status(tmp_path, now=utcnow() + timedelta(days=10))
    by_source = {s.source: s for s in later.sources}
    assert by_source["kev"].stale is True  # 10d > 7d threshold
    assert by_source["epss"].stale is True
    assert by_source["nvd"].stale is False  # 10d < 30d threshold
    assert later.any_stale is True
