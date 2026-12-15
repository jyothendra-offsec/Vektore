"""Compute, store and confirm per-engagement CVE candidates.

This is the bridge between the two databases: it reads CPEs from the engagement's facts,
matches them against the global CVE snapshot, and writes :class:`CveCandidate` rows into
the engagement database. Confirmed candidates (those with uploaded verification evidence)
are never recomputed away — a refresh rebuilds only the low/medium rows around them.
"""

from pathlib import Path

from sqlalchemy import select
from sqlalchemy.orm import Session

from vektore.cve import matching
from vektore.cve.db import cve_data_exists, open_cve_db
from vektore.storage.models import (
    AuditLog,
    CveCandidate,
    CveConfidence,
    EntityType,
    Evidence,
    Fact,
    Service,
)

_OS_CPE_KEYS = ["os.cpe", "smb.os_cpe"]


def _engagement_cpes(session: Session) -> list[tuple[str, int | None, int | None]]:
    """Distinct (cpe, host_id, service_id) triples from the engagement's facts.

    Service CPEs carry their service and host; OS CPEs are host-level (service_id None).
    """
    out: list[tuple[str, int | None, int | None]] = []
    seen: set[tuple[str, int | None, int | None]] = set()

    host_of_service = {s.id: s.host_id for s in session.scalars(select(Service))}
    service_facts = session.scalars(
        select(Fact).where(Fact.entity_type == EntityType.SERVICE, Fact.key == "service.cpe")
    )
    for fact in service_facts:
        host_id = host_of_service.get(fact.entity_id)
        for cpe in _as_list(fact.value):
            key = (cpe, host_id, fact.entity_id)
            if key not in seen:
                seen.add(key)
                out.append(key)

    host_facts = session.scalars(
        select(Fact).where(Fact.entity_type == EntityType.HOST, Fact.key.in_(_OS_CPE_KEYS))
    )
    for fact in host_facts:
        for cpe in _as_list(fact.value):
            key = (cpe, fact.entity_id, None)
            if key not in seen:
                seen.add(key)
                out.append(key)
    return out


def _as_list(value: object) -> list[str]:
    if isinstance(value, list):
        return [v for v in value if isinstance(v, str)]
    if isinstance(value, str):
        return [value]
    return []


def compute_candidates(
    engagement_session: Session, cve_session: Session
) -> list[matching.Candidate]:
    """Match every engagement CPE and return ranked, de-duplicated candidates."""
    by_key: dict[tuple[str, int | None, int | None], matching.Candidate] = {}
    for cpe, host_id, service_id in _engagement_cpes(engagement_session):
        for cand in matching.candidates_for_cpe(
            cve_session, cpe, host_id=host_id, service_id=service_id
        ):
            by_key[(cand.cve_id, cand.host_id, cand.service_id)] = cand
    return matching.rank(list(by_key.values()))


def store_candidates(session: Session, computed: list[matching.Candidate]) -> int:
    """Replace the low/medium rows with freshly computed ones; keep confirmed rows."""
    existing = session.scalars(select(CveCandidate)).all()
    confirmed_keys = {
        (r.cve_id, r.host_id, r.service_id)
        for r in existing
        if r.confidence == CveConfidence.CONFIRMED
    }
    for row in existing:
        if row.confidence != CveConfidence.CONFIRMED:
            session.delete(row)
    session.flush()

    added = 0
    for c in computed:
        if (c.cve_id, c.host_id, c.service_id) in confirmed_keys:
            continue
        session.add(
            CveCandidate(
                cve_id=c.cve_id,
                host_id=c.host_id,
                service_id=c.service_id,
                confidence=CveConfidence(c.confidence),
                cvss_score=c.cvss_score,
                severity=c.severity,
                epss_score=c.epss_score,
                kev=c.kev,
                exploit=c.exploit,
                description=c.description,
                matched_cpe=c.matched_cpe,
            )
        )
        added += 1
    return added


def refresh_candidates(engagement_session: Session, data_dir: Path) -> int:
    """Recompute candidates against the current snapshot. No-op when no data exists."""
    if not cve_data_exists(data_dir):
        return 0
    engine = open_cve_db(data_dir, create=False)
    try:
        with Session(engine) as cve_session:
            computed = compute_candidates(engagement_session, cve_session)
    finally:
        engine.dispose()
    return store_candidates(engagement_session, computed)


def confirm_candidate(
    session: Session, candidate_id: int, evidence: Evidence
) -> CveCandidate | None:
    """Promote a candidate to confirmed, attaching the verification evidence. Audited."""
    row = session.get(CveCandidate, candidate_id)
    if row is None:
        return None
    row.confidence = CveConfidence.CONFIRMED
    row.evidence_id = evidence.id
    session.add(
        AuditLog(
            action="cve.confirm",
            entity_type=None,
            entity_id=None,
            detail={
                "cve_id": row.cve_id,
                "host_id": row.host_id,
                "service_id": row.service_id,
                "evidence_sha256": evidence.sha256,
            },
        )
    )
    return row
