"""Match service/OS CPEs against the CVE snapshot and assign a confidence tier.

Matching is CPE-based, never a regex against a raw banner: a CPE carries vendor,
product and version in fixed fields, so backported fixes and spoofed banner strings
cannot silently widen a match the way substring matching on a banner would.

Tiers:
    low      a version-range (or exact) CPE match, and nothing more.
    medium   corroborated by a second signal: listed in CISA KEV, EPSS over 0.5, or a
             public exploit exists.
    confirmed never assigned here. It requires a user-uploaded verification and is set
             only when evidence is attached (see the candidates service/web layer).
"""

import re
from dataclasses import dataclass

from sqlalchemy import select
from sqlalchemy.orm import Session

from vektore.cve.db import CveCpe, CveEntry, EpssScore, ExploitRef, KevEntry
from vektore.cve.sources import parse_cpe

EPSS_MEDIUM_THRESHOLD = 0.5

TIER_LOW = "low"
TIER_MEDIUM = "medium"
TIER_CONFIRMED = "confirmed"


# --- version comparison ----------------------------------------------------------


def _vkey(version: str) -> list[tuple]:
    """A sortable key for a dotted version.

    Numeric segments compare numerically; this covers the plain numeric versions
    (``2.4.49``, ``2.13.0``) that CPE range bounds use. Pre-release tags such as
    ``beta9`` appear in NVD as their own exact CPEs, not inside ranges, so a simple
    comparator is enough here.
    """
    key: list[tuple] = []
    for seg in re.split(r"[.\-_+]", version):
        if seg.isdigit():
            key.append((1, int(seg), ""))
        else:
            key.append((0, 0, seg.lower()))
    return key


def version_in_range(
    version: str,
    start: str | None,
    start_incl: bool,
    end: str | None,
    end_incl: bool,
) -> bool:
    v = _vkey(version)
    if start is not None:
        s = _vkey(start)
        if (v < s) or (not start_incl and v == s):
            return False
    if end is not None:
        e = _vkey(end)
        if (v > e) or (not end_incl and v == e):
            return False
    return True


def _versions_equal(a: str, b: str) -> bool:
    return _vkey(a) == _vkey(b)


# --- signals and tiers -----------------------------------------------------------


@dataclass(frozen=True)
class CveSignals:
    cve_id: str
    description: str | None
    cvss_score: float | None
    severity: str | None
    epss_score: float | None
    kev: bool
    exploit: bool


def tier_for(signals: CveSignals) -> str:
    """low by default; medium when any corroborating signal is present."""
    epss_high = signals.epss_score is not None and signals.epss_score > EPSS_MEDIUM_THRESHOLD
    if signals.kev or epss_high or signals.exploit:
        return TIER_MEDIUM
    return TIER_LOW


def signals_for(session: Session, cve_ids: set[str]) -> dict[str, CveSignals]:
    """Fetch description, CVSS, EPSS, KEV and exploit signals for a set of CVEs in bulk."""
    if not cve_ids:
        return {}
    entries = {
        e.cve_id: e for e in session.scalars(select(CveEntry).where(CveEntry.cve_id.in_(cve_ids)))
    }
    kev = set(session.scalars(select(KevEntry.cve_id).where(KevEntry.cve_id.in_(cve_ids))))
    epss = dict(
        session.execute(
            select(EpssScore.cve_id, EpssScore.score).where(EpssScore.cve_id.in_(cve_ids))
        ).all()
    )
    exploit = set(session.scalars(select(ExploitRef.cve_id).where(ExploitRef.cve_id.in_(cve_ids))))
    out: dict[str, CveSignals] = {}
    for cve_id in cve_ids:
        entry = entries.get(cve_id)
        out[cve_id] = CveSignals(
            cve_id=cve_id,
            description=entry.description if entry else None,
            cvss_score=entry.cvss_score if entry else None,
            severity=entry.severity if entry else None,
            epss_score=epss.get(cve_id),
            kev=cve_id in kev,
            exploit=cve_id in exploit,
        )
    return out


# --- matching --------------------------------------------------------------------


@dataclass(frozen=True)
class Candidate:
    cve_id: str
    host_id: int | None
    service_id: int | None
    confidence: str
    cvss_score: float | None
    severity: str | None
    epss_score: float | None
    kev: bool
    exploit: bool
    description: str | None
    matched_cpe: str


def _cpe_row_matches(row: CveCpe, service_version: str | None) -> bool:
    has_range = bool(row.version_start or row.version_end)
    if row.version:  # the CVE CPE pins an exact version
        return service_version is not None and _versions_equal(service_version, row.version)
    if has_range:
        if service_version is None:
            return False
        return version_in_range(
            service_version,
            row.version_start,
            row.version_start_incl,
            row.version_end,
            row.version_end_incl,
        )
    # No version and no range: every version of this product is vulnerable.
    return True


def matching_cve_ids(session: Session, cpe: str) -> set[str]:
    """CVE ids whose vulnerable CPEs match this service/OS CPE."""
    parts = parse_cpe(cpe)
    if not parts.vendor or not parts.product:
        return set()
    rows = session.scalars(
        select(CveCpe).where(CveCpe.vendor == parts.vendor, CveCpe.product == parts.product)
    )
    return {row.cve_id for row in rows if _cpe_row_matches(row, parts.version)}


def candidates_for_cpe(
    session: Session, cpe: str, *, host_id: int | None, service_id: int | None
) -> list[Candidate]:
    """All candidates a single CPE produces, each with its computed tier."""
    ids = matching_cve_ids(session, cpe)
    signals = signals_for(session, ids)
    candidates = []
    for cve_id in ids:
        sig = signals[cve_id]
        candidates.append(
            Candidate(
                cve_id=cve_id,
                host_id=host_id,
                service_id=service_id,
                confidence=tier_for(sig),
                cvss_score=sig.cvss_score,
                severity=sig.severity,
                epss_score=sig.epss_score,
                kev=sig.kev,
                exploit=sig.exploit,
                description=sig.description,
                matched_cpe=cpe,
            )
        )
    return candidates


def rank(candidates: list[Candidate]) -> list[Candidate]:
    """KEV first, then EPSS descending, then CVSS descending, then CVE id for stability."""
    return sorted(
        candidates,
        key=lambda c: (not c.kev, -(c.epss_score or 0.0), -(c.cvss_score or 0.0), c.cve_id),
    )
