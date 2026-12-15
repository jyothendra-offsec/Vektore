"""Build a Markdown engagement report.

Report findings are weaknesses observed in tool output that are not waived; each links to
the evidence that triggered it. Coverage gaps (not-yet-checked items) are shown on the
live page, not in the report. Secrets are masked. Waived findings are listed separately
with their reason.

Every value that originates from tool output or user input is escaped before it is placed
in the Markdown, so a hostname like ``x](http://evil)`` or one containing backticks cannot
inject a link, raw HTML or a code fence.
"""

import html
import math
import re
from dataclasses import dataclass
from datetime import UTC, datetime

from vektore.rules.matcher import Finding
from vektore.services.masking import mask_secret
from vektore.storage.models import Credential
from vektore.storage.registry import EngagementInfo


@dataclass(frozen=True)
class ReportCve:
    """A confirmed CVE candidate, flattened for the report (no ORM access needed)."""

    cve_id: str
    nvd_url: str
    severity: str | None
    cvss_score: float | None
    epss_score: float | None
    kev: bool
    exploit: bool
    description: str | None
    host_ip: str | None
    service: str | None
    matched_cpe: str | None
    evidence_sha256: str | None


SEVERITY_LABEL = {"high": "High", "medium": "Medium", "low": "Low", "info": "Info"}
_TEXT_SPECIALS = set("\\`*_{}[]()#!|~")
_BACKTICK_RUN = re.compile(r"`+")


def md_text(value: object) -> str:
    """Escape an untrusted value for inline Markdown text.

    Neutralises links and images ([](), !), emphasis (* _), code (`), tables (|),
    braces, and raw HTML (< > &). Newlines are flattened so a value cannot start a new
    block or table row.
    """
    text = str(value).replace("\r", " ").replace("\n", " ")
    out: list[str] = []
    for ch in text:
        if ch == "&":
            out.append("&amp;")
        elif ch == "<":
            out.append("&lt;")
        elif ch == ">":
            out.append("&gt;")
        elif ch in _TEXT_SPECIALS:
            out.append("\\" + ch)
        else:
            out.append(ch)
    return "".join(out)


def md_code(value: object) -> str:
    """Wrap an untrusted value in an inline code span that it cannot break out of.

    The fence is one backtick longer than the longest backtick run in the value, per
    CommonMark, so embedded backticks (including ``` ``` ```) stay literal. Inside a code
    span, brackets, parentheses and HTML are inert, so links and markup cannot be injected.
    """
    text = str(value).replace("\r", " ").replace("\n", " ")
    longest = max((len(m.group()) for m in _BACKTICK_RUN.finditer(text)), default=0)
    fence = "`" * (longest + 1)
    needs_pad = (
        bool(longest)
        or text.startswith("`")
        or text.endswith("`")
        or (text.startswith(" ") and text.endswith(" "))
    )
    inner = f" {text} " if needs_pad else text
    return f"{fence}{inner}{fence}"


def _evidence_link(slug: str, ref) -> str:  # noqa: ANN001
    where = f" ({md_text(ref.locator)})" if ref.locator else ""
    label = md_code(ref.sha256[:12] + "…")
    return f"[{label}](/api/engagements/{slug}/evidence/{ref.sha256}){where}"


def build_markdown(
    slug: str,
    engagement: EngagementInfo,
    findings: list[Finding],
    waived: list[tuple[Finding, str, str]],
    credentials: list[Credential],
    cve_confirmed: list[ReportCve] | None = None,
) -> str:
    now = datetime.now(UTC).replace(microsecond=0)
    lines: list[str] = []
    lines.append(f"# {md_text(engagement.name)}: engagement report")
    lines.append("")
    lines.append(f"Generated {now.isoformat()}  ")
    scope = ", ".join(md_code(s.value) for s in engagement.scope) or "none"
    lines.append(f"Scope: {scope}")
    lines.append("")
    lines.append(
        "Secrets are masked in this report. The live tool can reveal a secret as a "
        "separate, audited action."
    )
    lines.append("")

    lines.append("## Observed (tool output)")
    lines.append("")
    if findings:
        for finding in findings:
            severity = SEVERITY_LABEL.get(finding.severity, finding.severity)
            lines.append(f"### {severity} — {md_text(finding.title)}")
            lines.append("")
            lines.append(
                f"- Affected: {md_code(finding.entity_label)} ({md_text(finding.entity_type)})"
            )
            lines.append(f"- {md_text(finding.advice)}")
            if finding.evidence:
                refs = "; ".join(_evidence_link(slug, ref) for ref in finding.evidence)
                lines.append(f"- Evidence: {refs}")
            for url in finding.references:
                lines.append(f"- Reference: {md_text(url)}")
            lines.append("")
    else:
        lines.append("No findings observed in tool output.")
        lines.append("")

    if cve_confirmed:
        lines.append("## Confirmed CVEs")
        lines.append("")
        lines.append(
            "Matched from service CPEs and verified against uploaded output "
            "(Observed — tool output)."
        )
        lines.append("")
        for cve in cve_confirmed:
            severity = SEVERITY_LABEL.get((cve.severity or "").lower(), cve.severity or "—")
            lines.append(f"### {severity} — [{md_text(cve.cve_id)}]({cve.nvd_url})")
            lines.append("")
            where = md_code(cve.service) if cve.service else "host"
            host = f" on {md_code(cve.host_ip)}" if cve.host_ip else ""
            lines.append(f"- Affected: {where}{host}")
            cvss = f"{cve.cvss_score:.1f}" if cve.cvss_score is not None else "—"
            epss = f"{cve.epss_score:.3f}" if cve.epss_score is not None else "—"
            lines.append(
                f"- CVSS {cvss}; EPSS {epss}; "
                f"KEV {'yes' if cve.kev else 'no'}; exploit {'yes' if cve.exploit else 'no'}"
            )
            if cve.description:
                lines.append(f"- {md_text(cve.description[:200])}")
            if cve.matched_cpe:
                lines.append(f"- Matched CPE: {md_code(cve.matched_cpe)}")
            if cve.evidence_sha256:
                label = md_code(cve.evidence_sha256[:12] + "…")
                link = f"/api/engagements/{slug}/evidence/{cve.evidence_sha256}"
                lines.append(f"- Verification: [{label}]({link})")
            lines.append("")

    if credentials:
        lines.append("## Credentials recovered")
        lines.append("")
        lines.append("| User | Type | Secret | Validated on |")
        lines.append("| --- | --- | --- | --- |")
        for cred in credentials:
            user = f"{cred.username}@{cred.domain_name}" if cred.domain_name else cred.username
            hosts = ", ".join(sorted(v.host.ip or "?" for v in cred.validations)) or "—"
            secret = mask_secret(cred.secret) or "—"
            kind = md_text(cred.secret_type.value)
            lines.append(f"| {md_text(user)} | {kind} | {secret} | {md_text(hosts)} |")
        lines.append("")

    if waived:
        lines.append("## Waived")
        lines.append("")
        for finding, status, reason in waived:
            lines.append(
                f"- **{md_text(finding.title)}** on {md_code(finding.entity_label)} "
                f"— {md_text(status)}: {md_text(reason)}"
            )
        lines.append("")

    return "\n".join(lines)


# --- PDF report ---------------------------------------------------------------------------
#
# The PDF is built from an HTML document rendered by WeasyPrint. WeasyPrint needs native
# libraries (Pango/Cairo/GDK-Pixbuf) that are not present on every host — notably a bare
# Windows box. The renderer imports it lazily and raises PdfUnavailable with a clear message
# when it cannot load, so the endpoint degrades to an explanation instead of a 500. The
# Docker image installs the libraries, so the PDF works there.


class PdfUnavailable(RuntimeError):
    """Raised when WeasyPrint and its native libraries are not available on this host."""


@dataclass(frozen=True)
class ReportSummary:
    hosts: int = 0
    services: int = 0
    credentials: int = 0
    attempts: int = 0
    cve_confirmed: int = 0
    cve_medium: int = 0
    cve_low: int = 0
    findings_high: int = 0
    findings_medium: int = 0
    findings_low: int = 0
    findings_info: int = 0


_SEV_COLOR = {"high": "#b3261e", "medium": "#c77700", "low": "#2a7d46", "info": "#5b7083"}
_KIND_COLOR = {
    "host": "#2a9d4a",
    "quarantine": "#e08a1e",
    "domain": "#8458d8",
    "service": "#5b7083",
    "account": "#6b7280",
    "credential": "#4a7fd4",
}
_GRAPH_MAX_NODES = 80


def _h(value: object) -> str:
    """Escape an untrusted value for HTML text/attribute context."""
    return html.escape(str(value), quote=True)


def _css_string(value: str) -> str:
    """Escape a value for use inside a CSS string literal (e.g. a @page footer)."""
    return value.replace("\\", "\\\\").replace('"', '\\"').replace("\n", " ")


def build_graph_svg(graph: dict, *, width: int = 760, height: int = 460) -> str:
    """A compact, deterministic network diagram from Cytoscape graph data.

    Pure Python — no browser. Nodes are laid out on a circle and coloured by kind; edges
    are drawn as lines. Capped at a readable node count. Values are HTML-escaped.
    """
    nodes = [n.get("data", {}) for n in graph.get("nodes", [])]
    nodes = [d for d in nodes if d.get("id")][:_GRAPH_MAX_NODES]
    kept = {d["id"] for d in nodes}
    if not nodes:
        return '<p class="muted">No entities to graph yet.</p>'

    cx, cy = width / 2, height / 2
    radius = min(width, height) / 2 - 56
    pos: dict[str, tuple[float, float]] = {}
    step = (2 * math.pi) / len(nodes)
    for i, d in enumerate(nodes):
        angle = -math.pi / 2 + i * step
        pos[d["id"]] = (cx + radius * math.cos(angle), cy + radius * math.sin(angle))

    parts = [f'<svg viewBox="0 0 {width} {height}" xmlns="http://www.w3.org/2000/svg">']
    for e in graph.get("edges", []):
        data = e.get("data", {})
        s, t = data.get("source"), data.get("target")
        if s in kept and t in kept:
            x1, y1 = pos[s]
            x2, y2 = pos[t]
            stroke = "#d05a5a" if data.get("admin") else "#c3c8d4"
            parts.append(
                f'<line x1="{x1:.1f}" y1="{y1:.1f}" x2="{x2:.1f}" y2="{y2:.1f}" '
                f'stroke="{stroke}" stroke-width="1" />'
            )
    for d in nodes:
        x, y = pos[d["id"]]
        color = _KIND_COLOR.get(d.get("kind", ""), "#6b7280")
        label = _h(str(d.get("label", ""))[:22])
        parts.append(f'<circle cx="{x:.1f}" cy="{y:.1f}" r="7" fill="{color}" />')
        parts.append(
            f'<text x="{x:.1f}" y="{y - 10:.1f}" font-size="8" text-anchor="middle" '
            f'fill="#333">{label}</text>'
        )
    parts.append("</svg>")
    return "".join(parts)


def _sev_badge(severity: str | None) -> str:
    key = (severity or "").lower()
    color = _SEV_COLOR.get(key, "#5b7083")
    label = SEVERITY_LABEL.get(key, severity or "—")
    return f'<span class="badge" style="background:{color}">{_h(label)}</span>'


def build_report_html(
    slug: str,
    engagement: EngagementInfo,
    findings: list[Finding],
    waived: list[tuple[Finding, str, str]],
    credentials: list[Credential],
    cve_confirmed: list[ReportCve],
    summary: ReportSummary,
    graph_svg: str = "",
) -> str:
    """A print-oriented HTML report for WeasyPrint: cover, summary, TOC, sections, graph."""
    now = datetime.now(UTC).replace(microsecond=0)
    name = _h(engagement.name)
    footer = _css_string(f"{engagement.name} — confidential")
    scope = ", ".join(_h(s.value) for s in engagement.scope) or "none"
    high = [f for f in findings if f.severity == "high"]

    css = f"""
    @page {{
      size: A4;
      margin: 2cm 1.8cm 2.4cm 1.8cm;
      @bottom-left {{ content: "{footer}"; font-size: 8pt; color: #888; }}
      @bottom-right {{
        content: "Page " counter(page) " of " counter(pages);
        font-size: 8pt; color: #888;
      }}
    }}
    @page cover {{ margin: 0; @bottom-left {{ content: ""; }} @bottom-right {{ content: ""; }} }}
    body {{ font-family: "DejaVu Sans", "Helvetica", sans-serif; font-size: 10pt;
            color: #1a1a1a; line-height: 1.45; }}
    h1 {{ font-size: 18pt; }} h2 {{ font-size: 14pt; border-bottom: 1px solid #ddd;
            padding-bottom: 3px; margin-top: 1.4em; }}
    h3 {{ font-size: 11pt; margin-bottom: 2px; }}
    .cover {{ page: cover; height: 100vh; background: #16263b; color: #fff;
              padding: 4cm 2.4cm; box-sizing: border-box; }}
    .cover h1 {{ font-size: 30pt; margin: 0 0 0.2em; color: #fff; }}
    .cover .sub {{ font-size: 13pt; color: #9db3cf; }}
    .cover .meta {{ margin-top: 3cm; font-size: 11pt; color: #cdd8e6; }}
    .cover .meta div {{ margin: 0.35em 0; }}
    table {{ border-collapse: collapse; width: 100%; font-size: 9pt; margin: 0.4em 0; }}
    th, td {{ border: 1px solid #ddd; padding: 4px 6px; text-align: left; vertical-align: top; }}
    th {{ background: #f3f5f8; }}
    code {{ font-family: "DejaVu Sans Mono", monospace; font-size: 8.5pt; background: #f3f5f8;
            padding: 0 2px; }}
    .badge {{ color: #fff; font-size: 8pt; padding: 1px 6px; border-radius: 3px;
              white-space: nowrap; }}
    .cards {{ margin: 0.6em 0; }}
    .card {{ display: inline-block; vertical-align: top; border: 1px solid #c9d0da;
             border-radius: 6px; padding: 8px 16px; min-width: 80px; margin: 0 8px 8px 0; }}
    .card .n {{ font-size: 20pt; font-weight: 700; }}
    .card .l {{ font-size: 8pt; color: #666; text-transform: uppercase; letter-spacing: .04em; }}
    .toc li {{ margin: 2px 0; }}
    .muted {{ color: #777; }}
    .finding {{ margin: 0.7em 0; padding-left: 8px; border-left: 3px solid #ddd; }}
    .graph {{ border: 1px solid #e2e6ec; border-radius: 6px; padding: 6px; }}
    """

    def card(n: object, label: str) -> str:
        return (
            f'<div class="card"><div class="n">{_h(n)}</div><div class="l">{_h(label)}</div></div>'
        )

    out: list[str] = ["<!doctype html><html><head><meta charset='utf-8'>"]
    out.append(f"<title>{name} — engagement report</title><style>{css}</style></head><body>")

    # Cover
    out.append('<section class="cover">')
    out.append(f"<h1>{name}</h1><div class='sub'>Penetration test engagement report</div>")
    out.append("<div class='meta'>")
    out.append(f"<div>Generated: {now.date().isoformat()}</div>")
    out.append(f"<div>Scope: {scope}</div>")
    out.append("<div>Prepared with Vektore</div>")
    out.append("</div></section>")

    # Executive summary
    out.append("<h2 id='summary'>Executive summary</h2>")
    out.append('<div class="cards">')
    out.append(card(summary.hosts, "Hosts"))
    out.append(card(summary.services, "Services"))
    out.append(card(summary.credentials, "Credentials"))
    out.append(card(summary.cve_confirmed, "Confirmed CVEs"))
    out.append(card(len(high), "Critical findings"))
    out.append("</div>")
    out.append(
        f"<p>This engagement covers {summary.hosts} host(s) and {summary.services} service(s). "
        f"{summary.credentials} credential(s) were recovered. "
        f"Findings: {summary.findings_high} high, {summary.findings_medium} medium, "
        f"{summary.findings_low} low. "
        f"CVEs: {summary.cve_confirmed} confirmed, {summary.cve_medium} medium, "
        f"{summary.cve_low} low confidence.</p>"
    )
    if high:
        out.append("<p><strong>Critical findings:</strong></p><ul>")
        for f in high:
            out.append(f"<li>{_sev_badge('high')} {_h(f.title)} — {_h(f.entity_label)}</li>")
        out.append("</ul>")

    # Table of contents
    out.append("<h2>Contents</h2><ol class='toc'>")
    out.append("<li>Executive summary</li>")
    out.append("<li>Engagement graph</li>")
    out.append("<li>Observed findings</li>")
    if cve_confirmed:
        out.append("<li>Confirmed CVEs</li>")
    if credentials:
        out.append("<li>Credentials recovered</li>")
    if waived:
        out.append("<li>Waived</li>")
    out.append("</ol>")

    # Graph
    out.append("<h2 id='graph'>Engagement graph</h2>")
    out.append(f'<div class="graph">{graph_svg}</div>')
    out.append(
        "<p class='muted'>Hosts (green), domains (purple), services (slate), accounts (grey), "
        "credentials (blue). Red edges mark admin access. The live tool shows the full "
        "interactive graph.</p>"
    )

    # Findings
    out.append("<h2 id='findings'>Observed findings</h2>")
    if findings:
        for f in findings:
            out.append('<div class="finding">')
            out.append(f"<h3>{_sev_badge(f.severity)} {_h(f.title)}</h3>")
            out.append(
                f"<div class='muted'>{_h(f.entity_label)} ({_h(f.entity_type)})</div>"
                f"<div>{_h(f.advice)}</div>"
            )
            out.append("</div>")
    else:
        out.append("<p class='muted'>No findings observed in tool output.</p>")

    # Confirmed CVEs
    if cve_confirmed:
        out.append("<h2 id='cves'>Confirmed CVEs</h2>")
        out.append(
            "<table><thead><tr><th>CVE</th><th>Severity</th><th>CVSS</th><th>EPSS</th>"
            "<th>KEV</th><th>Affected</th></tr></thead><tbody>"
        )
        for cve in cve_confirmed:
            cvss = f"{cve.cvss_score:.1f}" if cve.cvss_score is not None else "—"
            epss = f"{cve.epss_score:.3f}" if cve.epss_score is not None else "—"
            where = cve.service or "host"
            host = f" on {cve.host_ip}" if cve.host_ip else ""
            out.append(
                f"<tr><td><code>{_h(cve.cve_id)}</code></td><td>{_sev_badge(cve.severity)}</td>"
                f"<td>{cvss}</td><td>{epss}</td><td>{'yes' if cve.kev else 'no'}</td>"
                f"<td>{_h(where)}{_h(host)}</td></tr>"
            )
        out.append("</tbody></table>")

    # Credentials
    if credentials:
        out.append("<h2 id='creds'>Credentials recovered</h2>")
        out.append(
            "<table><thead><tr><th>User</th><th>Type</th><th>Secret</th>"
            "<th>Validated on</th></tr></thead><tbody>"
        )
        for cred in credentials:
            user = f"{cred.username}@{cred.domain_name}" if cred.domain_name else cred.username
            hosts = ", ".join(sorted(v.host.ip or "?" for v in cred.validations)) or "—"
            secret = mask_secret(cred.secret) or "—"
            out.append(
                f"<tr><td>{_h(user)}</td><td>{_h(cred.secret_type.value)}</td>"
                f"<td><code>{_h(secret)}</code></td><td>{_h(hosts)}</td></tr>"
            )
        out.append("</tbody></table>")

    # Waived
    if waived:
        out.append("<h2 id='waived'>Waived</h2><ul>")
        for finding, status, reason in waived:
            out.append(
                f"<li><strong>{_h(finding.title)}</strong> on <code>{_h(finding.entity_label)}"
                f"</code> — {_h(status)}: {_h(reason)}</li>"
            )
        out.append("</ul>")

    out.append("</body></html>")
    return "".join(out)


def render_pdf(report_html: str) -> bytes:
    """Render report HTML to PDF bytes, or raise PdfUnavailable if WeasyPrint cannot load."""
    try:
        from weasyprint import HTML  # noqa: PLC0415
    except (ImportError, OSError) as exc:  # native libs missing on this host
        raise PdfUnavailable(
            "PDF export needs WeasyPrint and its native libraries (Pango, Cairo, "
            "GDK-Pixbuf), which are not installed on this host. They ship in the project's "
            "Docker image; on a bare host, follow "
            "https://doc.courtbouillon.org/weasyprint/stable/first_steps.html "
            "and reinstall. The Markdown report is always available."
        ) from exc
    return HTML(string=report_html).write_pdf()
