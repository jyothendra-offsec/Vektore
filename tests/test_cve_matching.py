"""Matching engine, confidence tiers, and ranking.

The CVE snapshot is built from the fixture feeds via the real update() + a mock
fetcher, so matching runs against genuine NVD CPE shapes.
"""

import gzip
from pathlib import Path

import pytest
from sqlalchemy.orm import Session

from pentest_state.cve import build, sources
from pentest_state.cve.db import CveCpe, CveEntry, open_cve_db
from pentest_state.cve.matching import (
    Candidate,
    CveSignals,
    candidates_for_cpe,
    matching_cve_ids,
    rank,
    tier_for,
    version_in_range,
)

FIX = Path(__file__).parent / "fixtures" / "cve"


def _fetcher():
    kev = (FIX / "kev.json").read_bytes()
    epss = gzip.compress((FIX / "epss.csv").read_bytes())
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
        return page1 if "startIndex=0" in url else page2

    return get


@pytest.fixture
def cve_session(tmp_path):
    build.update(tmp_path, get=_fetcher(), nvd_page_size=1)
    engine = open_cve_db(tmp_path, create=False)
    with Session(engine) as session:
        yield session
    engine.dispose()


# --- version_in_range unit tests -------------------------------------------------


def test_version_in_range_boundaries():
    # [2.0.1, 2.3.1)
    assert version_in_range("2.0.1", "2.0.1", True, "2.3.1", False)  # inclusive start
    assert version_in_range("2.3.0", "2.0.1", True, "2.3.1", False)
    assert not version_in_range("2.3.1", "2.0.1", True, "2.3.1", False)  # exclusive end
    assert not version_in_range("2.0.0", "2.0.1", True, "2.3.1", False)  # below start
    # exclusive start, inclusive end
    assert not version_in_range("2.0.1", "2.0.1", False, "2.3.1", True)
    assert version_in_range("2.3.1", "2.0.1", False, "2.3.1", True)


# --- tier logic ------------------------------------------------------------------


def _sig(kev=False, epss=None, exploit=False):
    return CveSignals("CVE-X", "d", 5.0, "MEDIUM", epss, kev, exploit)


def test_tier_low_without_corroboration():
    assert tier_for(_sig(epss=0.1)) == "low"
    assert tier_for(_sig()) == "low"


def test_tier_bumped_to_medium_by_each_signal():
    assert tier_for(_sig(kev=True)) == "medium"
    assert tier_for(_sig(epss=0.6)) == "medium"
    assert tier_for(_sig(epss=0.5)) == "low"  # strictly greater than 0.5
    assert tier_for(_sig(exploit=True)) == "medium"


# --- CPE matching against the fixture snapshot -----------------------------------


def test_exact_version_cpe_matches(cve_session):
    found = candidates_for_cpe(
        cve_session, "cpe:/a:apache:http_server:2.4.49", host_id=1, service_id=10
    )
    assert {c.cve_id for c in found} == {"CVE-2021-41773"}
    cand = found[0]
    assert cand.confidence == "medium"  # KEV-listed and EPSS high
    assert cand.kev is True and cand.host_id == 1 and cand.service_id == 10
    assert cand.matched_cpe == "cpe:/a:apache:http_server:2.4.49"


def test_version_within_range_matches(cve_session):
    found = candidates_for_cpe(
        cve_session, "cpe:/a:apache:log4j:2.14.0", host_id=1, service_id=None
    )
    assert {c.cve_id for c in found} == {"CVE-2021-44228"}
    assert found[0].confidence == "medium"


def test_version_outside_range_does_not_match(cve_session):
    assert matching_cve_ids(cve_session, "cpe:/a:apache:log4j:2.16.0") == set()
    # 2.12.2 is the exclusive upper bound of the 2.4.0-2.12.2 range → excluded.
    assert matching_cve_ids(cve_session, "cpe:/a:apache:log4j:2.12.2") == set()


def test_unknown_product_matches_nothing(cve_session):
    assert matching_cve_ids(cve_session, "cpe:/a:nginx:nginx:1.25.0") == set()


def test_low_tier_end_to_end(cve_session):
    """A product with no KEV/EPSS/exploit signal yields a low candidate."""
    cve_session.add(CveEntry(cve_id="CVE-2099-0001", description="quiet", cvss_score=5.0))
    cve_session.add(
        CveCpe(
            cve_id="CVE-2099-0001",
            cpe_uri="cpe:2.3:a:acme:widget:1.0:*:*:*:*:*:*:*",
            part="a",
            vendor="acme",
            product="widget",
            version="1.0",
        )
    )
    cve_session.flush()
    found = candidates_for_cpe(cve_session, "cpe:/a:acme:widget:1.0", host_id=2, service_id=3)
    assert len(found) == 1 and found[0].confidence == "low"


def test_matching_never_yields_confirmed(cve_session):
    for cpe in ("cpe:/a:apache:http_server:2.4.49", "cpe:/a:apache:log4j:2.14.0"):
        for cand in candidates_for_cpe(cve_session, cpe, host_id=1, service_id=1):
            assert cand.confidence in {"low", "medium"}


# --- ranking ---------------------------------------------------------------------


def _cand(cve_id, confidence="low", cvss=None, epss=None, kev=False, exploit=False):
    return Candidate(cve_id, 1, 1, confidence, cvss, None, epss, kev, exploit, None, "cpe")


def test_rank_orders_kev_then_epss_then_cvss():
    a = _cand("CVE-A", kev=False, epss=0.9, cvss=9.0)
    b = _cand("CVE-B", kev=True, epss=0.1, cvss=4.0)  # KEV wins despite low scores
    c = _cand("CVE-C", kev=False, epss=0.9, cvss=7.0)  # ties a on EPSS, loses on CVSS
    ordered = [x.cve_id for x in rank([a, b, c])]
    assert ordered == ["CVE-B", "CVE-A", "CVE-C"]
