"""Markdown report: confirmed findings only, evidence links, secrets masked, waived dropped."""

from collections.abc import Iterator
from pathlib import Path

import pytest
from fastapi.testclient import TestClient

from pentest_state.app import create_app
from pentest_state.config import Settings
from pentest_state.services.report import ReportCve, build_markdown
from pentest_state.storage.registry import EngagementInfo, ScopeItem, reset_engine_cache

FIXTURES = Path(__file__).parent / "fixtures" / "third_party" / "python-libnmap"
DIONAEA = FIXTURES / "dionaea_scan.xml"


@pytest.fixture
def client(tmp_path: Path) -> Iterator[TestClient]:
    reset_engine_cache()
    with TestClient(
        create_app(Settings(data_dir=tmp_path / "data")), base_url="http://localhost"
    ) as c:
        c.post("/api/engagements", json={"slug": "lab", "name": "Lab", "scope": ["172.28.0.0/16"]})
        with DIONAEA.open("rb") as fh:
            c.post(
                "/api/engagements/lab/uploads",
                files={"file": (DIONAEA.name, fh, "application/xml")},
            )
        yield c


def test_report_is_markdown_with_findings_and_evidence(client: TestClient) -> None:
    response = client.get("/api/engagements/lab/report.md")
    assert response.status_code == 200
    assert "text/markdown" in response.headers["content-type"]
    body = response.text
    assert body.startswith("# ")
    assert "Lab" in body
    assert "172.28.0.0/16" in body
    # The observed weakness and its evidence link appear.
    assert "## Observed (tool output)" in body
    assert "SMB signing not required" in body
    assert "172.28.1.3" in body
    assert "smb-security-mode" in body  # the fact locator
    sha_line = [ln for ln in body.splitlines() if "/api/engagements/lab/evidence/" in ln]
    assert sha_line, "expected an evidence link"
    # Coverage items are not report findings.
    assert "not yet checked" not in body.lower()


def test_report_excludes_waived_findings(client: TestClient) -> None:
    finding = next(
        f
        for f in client.get("/api/engagements/lab/findings").json()
        if f["rule_id"] == "smb-signing-disabled"
    )
    client.post(
        "/api/engagements/lab/waivers",
        json={
            "rule_id": finding["rule_id"],
            "entity_type": finding["entity_type"],
            "entity_ref": str(finding["entity_id"]),
            "status": "not_applicable",
            "reason": "accepted risk for this lab host",
        },
    )
    body = client.get("/api/engagements/lab/report.md").text
    findings_section = body.split("## Observed (tool output)", 1)[1].split("##", 1)[0]
    assert "SMB signing not required" not in findings_section
    assert "No findings observed in tool output." in findings_section
    waived_section = body.split("## Waived", 1)[1]
    assert "SMB signing not required" in waived_section
    assert "accepted risk for this lab host" in waived_section


def test_evidence_download_is_attachment(client: TestClient) -> None:
    sha = client.get("/api/engagements/lab/uploads").json()[0]["sha256"]
    response = client.get(f"/api/engagements/lab/evidence/{sha}")
    assert response.status_code == 200
    assert "attachment" in response.headers.get("content-disposition", "")
    assert b"<nmaprun" in response.content


def test_evidence_download_bad_sha_404(client: TestClient) -> None:
    assert client.get("/api/engagements/lab/evidence/" + "a" * 64).status_code == 404
    assert client.get("/api/engagements/lab/evidence/not-a-sha").status_code == 422


def test_md_text_escapes_a_link_injection() -> None:
    from pentest_state.services.report import md_text

    out = md_text("x](http://evil)")
    assert "](http://evil)" not in out
    assert out == "x\\]\\(http://evil\\)"


def test_md_code_contains_triple_backticks_without_breaking_out() -> None:
    from pentest_state.services.report import md_code

    out = md_code("a ``` b")
    # Fence must be longer than the 3-backtick run inside, and the content is preserved.
    assert out.startswith("````") and out.endswith("````")
    assert "```" in out
    # Stripping the outer fence leaves the original run intact.
    assert "a ``` b" in out


def test_md_text_neutralises_html_and_table_pipes() -> None:
    from pentest_state.services.report import md_text

    out = md_text("<script>|evil|")
    assert "<script>" not in out
    assert "&lt;script&gt;" in out
    assert "\\|evil\\|" in out


def test_evidence_download_is_audited(client: TestClient) -> None:
    sha = client.get("/api/engagements/lab/uploads").json()[0]["sha256"]
    client.get(f"/api/engagements/lab/evidence/{sha}")
    audit = client.get("/api/engagements/lab/audit").json()
    downloads = [a for a in audit if a["action"] == "evidence.download"]
    assert len(downloads) == 1
    assert downloads[0]["detail"]["sha256"] == sha


def _engagement() -> EngagementInfo:
    from datetime import datetime

    return EngagementInfo(
        slug="lab",
        name="Lab",
        created_at=datetime(2026, 1, 1),
        scope=[ScopeItem(kind="cidr", value="10.0.0.0/24")],
    )


def test_report_confirmed_cve_section_and_escaping() -> None:
    cve = ReportCve(
        cve_id="CVE-2021-41773",
        nvd_url="https://nvd.nist.gov/vuln/detail/CVE-2021-41773",
        severity="critical",
        cvss_score=9.8,
        epss_score=0.999,
        kev=True,
        exploit=True,
        description="path traversal [x](http://evil) and `backticks`",
        host_ip="10.0.0.5",
        service="443/tcp http",
        matched_cpe="cpe:/a:apache:http_server:2.4.49",
        evidence_sha256="a" * 64,
    )
    md = build_markdown("lab", _engagement(), [], [], [], [cve])
    assert "## Confirmed CVEs" in md
    assert "Observed — tool output" in md
    assert "[CVE-2021-41773](https://nvd.nist.gov/vuln/detail/CVE-2021-41773)" in md
    assert "KEV yes; exploit yes" in md
    assert "/api/engagements/lab/evidence/" + "a" * 64 in md
    # The untrusted description cannot inject a link or a code fence.
    assert "[x](http://evil)" not in md
    assert "\\[x\\]\\(http://evil\\)" in md


def test_report_omits_cve_section_when_none() -> None:
    md = build_markdown("lab", _engagement(), [], [], [], [])
    assert "## Confirmed CVEs" not in md
