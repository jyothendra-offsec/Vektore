"""PDF report: HTML builder, graph SVG, lazy renderer, and the endpoint (both outcomes)."""

from collections.abc import Iterator
from datetime import UTC, datetime
from pathlib import Path

import pytest
from fastapi.testclient import TestClient
from sqlalchemy.orm import Session

from pentest_state.app import create_app
from pentest_state.config import Settings
from pentest_state.rules.matcher import Finding
from pentest_state.services import report as report_mod
from pentest_state.services.report import (
    PdfUnavailable,
    ReportCve,
    ReportSummary,
    build_graph_svg,
    build_report_html,
    render_pdf,
)
from pentest_state.storage.evidence import EvidenceStore
from pentest_state.storage.models import Credential, Domain, Host, SecretType, Service
from pentest_state.storage.registry import (
    EngagementInfo,
    ScopeItem,
    create_engagement,
    get_engine,
    reset_engine_cache,
)


def _engagement() -> EngagementInfo:
    return EngagementInfo(
        slug="lab",
        name="Lab <corp>",  # the angle brackets must be escaped in the HTML
        created_at=datetime.now(UTC),
        scope=[ScopeItem(kind="cidr", value="198.51.100.0/24")],
    )


def _finding(severity: str, title: str) -> Finding:
    return Finding(
        rule_id="r1",
        title=title,
        scope="host",
        kind="weakness",
        severity=severity,
        entity_type="host",
        entity_id=1,
        entity_label="198.51.100.10",
        advice="Do the thing.",
        command=None,
    )


def test_build_graph_svg_shapes_and_cap() -> None:
    nodes = [{"data": {"id": f"host:{i}", "kind": "host", "label": f"h{i}"}} for i in range(100)]
    edges = [{"data": {"source": "host:0", "target": "host:1", "admin": True}}]
    svg = build_graph_svg({"nodes": nodes, "edges": edges})
    assert svg.startswith("<svg") and "</svg>" in svg
    assert svg.count("<circle") == report_mod._GRAPH_MAX_NODES  # capped
    assert "<line" in svg  # both endpoints are within the cap, so the edge is drawn


def test_build_graph_svg_escapes_labels() -> None:
    svg = build_graph_svg({"nodes": [{"data": {"id": "host:1", "kind": "host", "label": "<x>"}}]})
    assert "<x>" not in svg and "&lt;x&gt;" in svg


def test_build_graph_svg_empty() -> None:
    assert "No entities" in build_graph_svg({"nodes": [], "edges": []})


def test_build_report_html_sections_and_escaping() -> None:
    eng = _engagement()
    cred = Credential(
        username="alice",
        domain_name="corp.example",
        secret_type=SecretType.PASSWORD,
        secret="hunter2",
    )
    cve = ReportCve(
        cve_id="CVE-2021-41773",
        nvd_url="https://nvd.nist.gov/vuln/detail/CVE-2021-41773",
        severity="high",
        cvss_score=7.5,
        epss_score=0.9,
        kev=True,
        exploit=True,
        description="path traversal",
        host_ip="198.51.100.10",
        service="80/tcp http",
        matched_cpe="cpe:2.3:a:apache:http_server:2.4.49",
        evidence_sha256="abc123",
    )
    summary = ReportSummary(hosts=3, services=5, credentials=1, cve_confirmed=1, findings_high=1)
    html = build_report_html(
        "lab",
        eng,
        [_finding("high", "SMB signing disabled")],
        [(_finding("low", "Old TLS"), "accepted", "compensating control")],
        [cred],
        [cve],
        summary,
        build_graph_svg({"nodes": [{"data": {"id": "host:1", "kind": "host", "label": "h"}}]}),
    )
    assert "Executive summary" in html
    assert "Engagement graph" in html and "<svg" in html
    assert "SMB signing disabled" in html
    assert "CVE-2021-41773" in html
    assert "Credentials recovered" in html
    assert "hunter2" not in html  # secret is masked
    assert "Lab &lt;corp&gt;" in html  # engagement name is escaped
    assert "@page" in html and "counter(page)" in html  # page numbering
    assert "compensating control" in html  # waived section


def test_render_pdf_either_renders_or_reports_unavailable() -> None:
    html = build_report_html("lab", _engagement(), [], [], [], [], ReportSummary(), "<svg></svg>")
    try:
        pdf = render_pdf(html)
    except PdfUnavailable as exc:
        assert "WeasyPrint" in str(exc)  # clear, actionable message
    else:
        assert pdf.startswith(b"%PDF")


def _seed(data_dir: Path) -> None:
    create_engagement(data_dir, "lab", "Lab", ["198.51.100.0/24"])
    with Session(get_engine(data_dir, "lab")) as session, session.begin():
        store = EvidenceStore(data_dir / "lab")
        store.save(session, b"seed", "seed.xml", "application/xml")
        host = Host(ip="198.51.100.10")
        domain = Domain(name="corp.example")
        session.add_all([host, domain])
        session.flush()
        session.add(Service(host_id=host.id, port=445, proto="tcp", state="open", name="smb"))


@pytest.fixture
def client(tmp_path: Path) -> Iterator[TestClient]:
    reset_engine_cache()
    d = tmp_path / "data"
    _seed(d)
    with TestClient(create_app(Settings(data_dir=d)), base_url="http://localhost") as c:
        yield c


def test_report_pdf_endpoint_success(client: TestClient, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr("pentest_state.web.api.render_pdf", lambda _html: b"%PDF-1.7\nfake")
    resp = client.get("/api/engagements/lab/report.pdf")
    assert resp.status_code == 200
    assert resp.headers["content-type"] == "application/pdf"
    assert "lab-report.pdf" in resp.headers["content-disposition"]
    assert resp.content.startswith(b"%PDF")


def test_report_pdf_endpoint_unavailable(
    client: TestClient, monkeypatch: pytest.MonkeyPatch
) -> None:
    def _raise(_html: str) -> bytes:
        raise PdfUnavailable("PDF export needs WeasyPrint and its native libraries.")

    monkeypatch.setattr("pentest_state.web.api.render_pdf", _raise)
    resp = client.get("/api/engagements/lab/report.pdf")
    assert resp.status_code == 501
    assert "WeasyPrint" in resp.text
