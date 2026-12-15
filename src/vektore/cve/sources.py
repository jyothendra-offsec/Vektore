"""Download and parse the four public vulnerability feeds.

Each ``parse_*`` function takes the raw feed bytes and returns structured rows, raising
``SourceFormatError`` if the bytes are not the shape we expect. Validation happens here,
before :mod:`vektore.cve.build` ever touches the database, so a truncated download
or an HTML error page can never replace good data.

Parsing is kept separate from fetching so tests can feed fixture bytes without any
network access.
"""

import csv
import gzip
import io
import json
import re
import urllib.request
from collections.abc import Callable
from dataclasses import dataclass, field
from datetime import datetime

Fetcher = Callable[[str], bytes]

_CVE_RE = re.compile(r"CVE-\d{4}-\d{4,}")
_HTTP_TIMEOUT = 60


class SourceFormatError(ValueError):
    """Raised when a feed's bytes do not match its documented structure."""


# --- CPE parsing -----------------------------------------------------------------


@dataclass(frozen=True)
class CpeParts:
    part: str | None
    vendor: str | None
    product: str | None
    version: str | None


def _split_cpe(body: str) -> list[str]:
    """Split a CPE body on unescaped colons."""
    fields: list[str] = []
    buf: list[str] = []
    escaped = False
    for ch in body:
        if escaped:
            buf.append(ch)
            escaped = False
        elif ch == "\\":
            buf.append(ch)
            escaped = True
        elif ch == ":":
            fields.append("".join(buf))
            buf = []
        else:
            buf.append(ch)
    fields.append("".join(buf))
    return fields


def _clean_version(value: str | None) -> str | None:
    """CPE wildcards ``*`` (any) and ``-`` (not applicable) are not real versions."""
    if value in (None, "", "*", "-"):
        return None
    return value


def parse_cpe(uri: str) -> CpeParts:
    """Parse a CPE 2.2 (``cpe:/...``) or 2.3 (``cpe:2.3:...``) URI.

    nmap emits 2.2 URIs; NVD emits 2.3. Both place part/vendor/product/version in the
    first fields, so one parser serves lookups on either side of the match.
    """
    text = uri.strip()
    if text.startswith("cpe:2.3:"):
        fields = _split_cpe(text[len("cpe:2.3:") :])
    elif text.startswith("cpe:/"):
        fields = _split_cpe(text[len("cpe:/") :])
    else:
        return CpeParts(None, None, None, None)

    def get(i: int) -> str | None:
        return fields[i].lower() if i < len(fields) and fields[i] else None

    return CpeParts(
        part=get(0),
        vendor=get(1),
        product=get(2),
        version=_clean_version(get(3)),
    )


# --- row shapes ------------------------------------------------------------------


@dataclass(frozen=True)
class KevRow:
    cve_id: str
    date_added: str | None
    due_date: str | None


@dataclass(frozen=True)
class EpssRow:
    cve_id: str
    score: float
    percentile: float | None


@dataclass(frozen=True)
class ExploitRow:
    cve_id: str
    source: str
    url: str


@dataclass(frozen=True)
class CpeRow:
    cpe_uri: str
    part: str | None
    vendor: str | None
    product: str | None
    version: str | None
    version_start: str | None = None
    version_start_incl: bool = False
    version_end: str | None = None
    version_end_incl: bool = False


@dataclass(frozen=True)
class CveRow:
    cve_id: str
    description: str | None
    published: datetime | None
    severity: str | None
    cvss_score: float | None
    cvss_version: str | None
    cpes: list[CpeRow] = field(default_factory=list)


# --- KEV -------------------------------------------------------------------------

KEV_URL = "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json"


def parse_kev(raw: bytes) -> tuple[str | None, list[KevRow]]:
    try:
        doc = json.loads(raw)
    except (ValueError, UnicodeDecodeError) as exc:
        raise SourceFormatError(f"KEV feed is not valid JSON: {exc}") from exc
    if not isinstance(doc, dict) or not isinstance(doc.get("vulnerabilities"), list):
        raise SourceFormatError("KEV feed has no 'vulnerabilities' array")
    rows: list[KevRow] = []
    for item in doc["vulnerabilities"]:
        cve_id = item.get("cveID")
        if not cve_id:
            continue
        rows.append(KevRow(cve_id, item.get("dateAdded"), item.get("dueDate")))
    if not rows:
        raise SourceFormatError("KEV feed listed no vulnerabilities")
    snapshot_date = doc.get("catalogVersion") or doc.get("dateReleased")
    return snapshot_date, rows


# --- EPSS ------------------------------------------------------------------------

EPSS_URL = "https://epss.cyentia.com/epss_scores-current.csv.gz"


def _maybe_gunzip(raw: bytes) -> bytes:
    if raw[:2] == b"\x1f\x8b":
        return gzip.decompress(raw)
    return raw


def parse_epss(raw: bytes) -> tuple[str | None, list[EpssRow]]:
    text = _maybe_gunzip(raw).decode("utf-8", errors="replace")
    lines = text.splitlines()
    snapshot_date: str | None = None
    while lines and lines[0].startswith("#"):
        comment = lines.pop(0)
        match = re.search(r"score_date:([^,\s]+)", comment)
        if match:
            snapshot_date = match.group(1)
    if not lines or [c.strip() for c in lines[0].split(",")[:3]] != ["cve", "epss", "percentile"]:
        raise SourceFormatError("EPSS feed is missing the 'cve,epss,percentile' header")
    rows: list[EpssRow] = []
    for line in lines[1:]:
        parts = line.split(",")
        if len(parts) < 2 or not parts[0].startswith("CVE-"):
            continue
        try:
            score = float(parts[1])
            percentile = float(parts[2]) if len(parts) > 2 and parts[2] else None
        except ValueError:
            continue
        rows.append(EpssRow(parts[0], score, percentile))
    if not rows:
        raise SourceFormatError("EPSS feed listed no scores")
    return snapshot_date, rows


# --- Exploit-DB ------------------------------------------------------------------

EXPLOITDB_URL = "https://gitlab.com/exploit-database/exploitdb/-/raw/main/files_exploits.csv"
_EXPLOITDB_PAGE = "https://www.exploit-db.com/exploits/{id}"


def parse_exploitdb(raw: bytes) -> list[ExploitRow]:
    text = raw.decode("utf-8", errors="replace")
    reader = csv.DictReader(io.StringIO(text))
    columns = reader.fieldnames or []
    if "codes" not in columns or "id" not in columns:
        raise SourceFormatError("Exploit-DB CSV is missing the 'id'/'codes' columns")
    rows: list[ExploitRow] = []
    for record in reader:
        edb_id = (record.get("id") or "").strip()
        codes = record.get("codes") or ""
        url = _EXPLOITDB_PAGE.format(id=edb_id) if edb_id else (record.get("source_url") or "")
        for cve_id in dict.fromkeys(_CVE_RE.findall(codes)):
            rows.append(ExploitRow(cve_id, "exploit-db", url))
    return rows


# --- NVD -------------------------------------------------------------------------

NVD_URL = "https://services.nvd.nist.gov/rest/json/cves/2.0"
NVD_PAGE_SIZE = 2000


def _parse_dt(value: str | None) -> datetime | None:
    if not value:
        return None
    try:
        dt = datetime.fromisoformat(value.replace("Z", "+00:00"))
    except ValueError:
        return None
    return dt.replace(tzinfo=None)


_CVSS_KEYS = (("cvssMetricV31", "3.1"), ("cvssMetricV30", "3.0"), ("cvssMetricV2", "2.0"))


def _cvss(metrics: dict) -> tuple[float | None, str | None, str | None]:
    for key, version in _CVSS_KEYS:
        entries = metrics.get(key)
        if entries:
            data = entries[0].get("cvssData", {})
            severity = data.get("baseSeverity") or entries[0].get("baseSeverity")
            return data.get("baseScore"), (severity.upper() if severity else None), version
    return None, None, None


def _cpe_rows(configurations: list) -> list[CpeRow]:
    rows: list[CpeRow] = []
    for conf in configurations:
        for node in conf.get("nodes", []):
            for match in node.get("cpeMatch", []):
                if not match.get("vulnerable"):
                    continue
                uri = match.get("criteria")
                if not uri:
                    continue
                parts = parse_cpe(uri)
                rows.append(
                    CpeRow(
                        cpe_uri=uri,
                        part=parts.part,
                        vendor=parts.vendor,
                        product=parts.product,
                        version=parts.version,
                        version_start=match.get("versionStartIncluding")
                        or match.get("versionStartExcluding"),
                        version_start_incl="versionStartIncluding" in match,
                        version_end=match.get("versionEndIncluding")
                        or match.get("versionEndExcluding"),
                        version_end_incl="versionEndIncluding" in match,
                    )
                )
    return rows


def parse_nvd_page(raw: bytes) -> tuple[int, str | None, list[CveRow]]:
    """Parse one NVD API 2.0 page. Returns (total_results, timestamp, cve rows)."""
    try:
        doc = json.loads(raw)
    except (ValueError, UnicodeDecodeError) as exc:
        raise SourceFormatError(f"NVD page is not valid JSON: {exc}") from exc
    if not isinstance(doc, dict) or "totalResults" not in doc or "vulnerabilities" not in doc:
        raise SourceFormatError("NVD page is missing 'totalResults'/'vulnerabilities'")
    rows: list[CveRow] = []
    for wrapper in doc["vulnerabilities"]:
        cve = wrapper.get("cve", {})
        cve_id = cve.get("id")
        if not cve_id:
            continue
        descriptions = [d["value"] for d in cve.get("descriptions", []) if d.get("lang") == "en"]
        score, severity, cvss_version = _cvss(cve.get("metrics", {}))
        rows.append(
            CveRow(
                cve_id=cve_id,
                description=descriptions[0] if descriptions else None,
                published=_parse_dt(cve.get("published")),
                severity=severity,
                cvss_score=score,
                cvss_version=cvss_version,
                cpes=_cpe_rows(cve.get("configurations", [])),
            )
        )
    return int(doc["totalResults"]), doc.get("timestamp"), rows


# --- HTTP fetch ------------------------------------------------------------------


def check_content_type(content_type: str) -> None:
    """Reject an HTML response: the feeds serve JSON/CSV/gzip, so HTML means an error page."""
    if "text/html" in content_type.lower():
        raise SourceFormatError(f"expected feed data, got an HTML page ({content_type})")


def https_get(url: str) -> bytes:
    """Fetch a URL over HTTPS only. Any other scheme is refused before a connection opens."""
    if not url.lower().startswith("https://"):
        raise ValueError(f"refusing to fetch a non-HTTPS URL: {url!r}")
    request = urllib.request.Request(  # noqa: S310  (scheme checked above)
        url, headers={"User-Agent": "vektore-cve-updater"}
    )
    with urllib.request.urlopen(request, timeout=_HTTP_TIMEOUT) as response:  # noqa: S310
        check_content_type(response.headers.get("Content-Type", ""))
        return response.read()
