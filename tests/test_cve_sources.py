"""Parse the four vulnerability feeds against trimmed real excerpts (tests/fixtures/cve).

No network: the parsers take raw bytes, so fixture bytes stand in for a download.
"""

import gzip
from pathlib import Path

import pytest

from pentest_state.cve.sources import (
    SourceFormatError,
    check_content_type,
    https_get,
    parse_cpe,
    parse_epss,
    parse_exploitdb,
    parse_kev,
    parse_nvd_page,
)

FIX = Path(__file__).parent / "fixtures" / "cve"


def test_parse_cpe_handles_2_2_and_2_3_and_junk():
    v22 = parse_cpe("cpe:/a:apache:http_server:2.4.49")
    assert (v22.part, v22.vendor, v22.product, v22.version) == (
        "a",
        "apache",
        "http_server",
        "2.4.49",
    )
    v23 = parse_cpe("cpe:2.3:a:apache:log4j:*:*:*:*:*:*:*:*")
    assert (v23.vendor, v23.product, v23.version) == ("apache", "log4j", None)
    junk = parse_cpe("not-a-cpe")
    assert junk == parse_cpe("not-a-cpe") and junk.vendor is None


def test_parse_kev_reads_dates_and_cve_ids():
    snapshot_date, rows = parse_kev((FIX / "kev.json").read_bytes())
    assert snapshot_date
    ids = {r.cve_id for r in rows}
    assert {"CVE-2021-44228", "CVE-2021-41773"} <= ids


def test_parse_kev_rejects_wrong_shape():
    with pytest.raises(SourceFormatError):
        parse_kev(b'{"not": "kev"}')
    with pytest.raises(SourceFormatError):
        parse_kev(b'{"vulnerabilities": []}')


def test_parse_epss_handles_gzip_and_comment_header():
    gz = gzip.compress((FIX / "epss.csv").read_bytes())
    snapshot_date, rows = parse_epss(gz)
    assert snapshot_date == "2026-12-14T12:00:20Z"
    by_id = {r.cve_id: r for r in rows}
    assert by_id["CVE-2021-44228"].score == pytest.approx(0.99999)
    assert by_id["CVE-2021-44228"].percentile == pytest.approx(1.0)


def test_parse_epss_accepts_plain_text_too():
    _, rows = parse_epss((FIX / "epss.csv").read_bytes())
    assert any(r.cve_id == "CVE-2021-41773" for r in rows)


def test_parse_epss_rejects_missing_header():
    with pytest.raises(SourceFormatError):
        parse_epss(b"something,else,entirely\nCVE-1,0.1,0.2\n")


def test_parse_exploitdb_extracts_cves_from_codes():
    rows = parse_exploitdb((FIX / "exploitdb.csv").read_bytes())
    by_id = {r.cve_id: r for r in rows}
    assert "CVE-2009-3699" in by_id  # row 16929, codes "CVE-2009-3699;OSVDB-58726"
    assert "CVE-2003-0087" in by_id
    assert by_id["CVE-2009-3699"].url == "https://www.exploit-db.com/exploits/16929"
    assert by_id["CVE-2009-3699"].source == "exploit-db"


def test_parse_exploitdb_rejects_wrong_columns():
    with pytest.raises(SourceFormatError):
        parse_exploitdb(b"a,b,c\n1,2,3\n")


def test_parse_nvd_exact_version_and_cvss():
    total, timestamp, rows = parse_nvd_page((FIX / "nvd_page1.json").read_bytes())
    assert total == 2 and timestamp
    cve = next(r for r in rows if r.cve_id == "CVE-2021-41773")
    assert cve.cvss_score == pytest.approx(9.8)
    assert cve.severity == "CRITICAL" and cve.cvss_version == "3.1"
    httpd = next(c for c in cve.cpes if c.product == "http_server")
    assert httpd.vendor == "apache" and httpd.version == "2.4.49"
    assert httpd.version_start is None and httpd.version_end is None


def test_parse_nvd_version_ranges():
    _, _, rows = parse_nvd_page((FIX / "nvd_page2.json").read_bytes())
    cve = next(r for r in rows if r.cve_id == "CVE-2021-44228")
    ranged = [c for c in cve.cpes if c.product == "log4j" and c.version_start]
    assert ranged, "expected at least one log4j range row"
    first = next(c for c in ranged if c.version_start == "2.0.1")
    assert first.version_start_incl is True
    assert first.version_end == "2.3.1" and first.version_end_incl is False


def test_parse_nvd_rejects_wrong_shape():
    with pytest.raises(SourceFormatError):
        parse_nvd_page(b"{}")


def test_check_content_type_rejects_html():
    check_content_type("application/json")  # no raise
    with pytest.raises(SourceFormatError):
        check_content_type("text/html; charset=utf-8")


def test_https_get_refuses_non_https():
    with pytest.raises(ValueError, match="HTTPS"):
        https_get("http://example.com/feed.json")
