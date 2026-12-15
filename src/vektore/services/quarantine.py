"""Review what fell outside scope: discard it, or admit a scope entry and replay the
records that now fall inside.
"""

from dataclasses import dataclass

from sqlalchemy import select
from sqlalchemy.orm import Session

from vektore.parsers.base import RecordAdapter
from vektore.services.ingest import ingest_records
from vektore.services.scope import ScopeMatcher
from vektore.storage.models import (
    AuditLog,
    Engagement,
    Evidence,
    Quarantine,
    QuarantineStatus,
    ScopeEntry,
)
from vektore.storage.registry import ScopeItem, classify_scope_entry


class ScopeValueError(ValueError):
    pass


@dataclass
class AdmitResult:
    admitted: int
    still_quarantined: int
    scope_value: str


def discard(session: Session, row_id: int) -> Quarantine | None:
    row = session.get(Quarantine, row_id)
    if row is None or row.status != QuarantineStatus.PENDING:
        return None
    row.status = QuarantineStatus.DISCARDED
    session.add(
        AuditLog(
            action="quarantine.discard",
            entity_type=row.entity_type,
            entity_id=row.id,
            detail={"reason": row.reason, "locator": row.locator},
        )
    )
    session.flush()
    return row


def admit_entry(session: Session, value: str, reason: str) -> AdmitResult:
    """Admit exactly the host or domain shown in quarantine, then replay every pending
    record against the widened scope. A single host IP becomes its own /32 and a domain is
    added as-is; a CIDR or any wider range is refused, so admitting can never pull in more
    than the entry under review. A reason is required and recorded in the audit log."""
    value = value.strip()
    if not value:
        raise ScopeValueError("a host or domain to admit is required")
    if not reason.strip():
        raise ScopeValueError("a reason is required to admit an entry")
    if "/" in value:
        raise ScopeValueError("admit a single host or domain, not a range or CIDR")
    item = classify_scope_entry(value)

    engagement = session.scalars(select(Engagement)).one()
    from vektore.storage.models import ScopeKind

    exists = any(e.kind.value == item.kind and e.value == item.value for e in engagement.scope)
    if not exists:
        session.add(
            ScopeEntry(engagement_id=engagement.id, kind=ScopeKind(item.kind), value=item.value)
        )
        session.flush()

    scope = ScopeMatcher(
        [ScopeItem(kind=e.kind.value, value=e.value) for e in session.scalars(select(ScopeEntry))]
    )

    pending = list(
        session.scalars(
            select(Quarantine)
            .where(Quarantine.status == QuarantineStatus.PENDING)
            .order_by(Quarantine.id)
        )
    )
    by_evidence: dict[int, list] = {}
    for row in pending:
        by_evidence.setdefault(row.evidence_id, []).append(row)

    before = session.query(Quarantine).filter_by(status=QuarantineStatus.PENDING).count()
    for evidence_id, rows in by_evidence.items():
        evidence = session.get(Evidence, evidence_id)
        for row in rows:
            session.delete(row)
        session.flush()
        records = [RecordAdapter.validate_python(row.payload) for row in rows]
        ingest_records(session, evidence, records, scope)
    session.flush()

    still = session.query(Quarantine).filter_by(status=QuarantineStatus.PENDING).count()
    admitted = before - still
    session.add(
        AuditLog(
            action="scope.admit",
            entity_type=None,
            entity_id=None,
            detail={
                "scope": item.value,
                "kind": item.kind,
                "reason": reason.strip(),
                "admitted": admitted,
            },
        )
    )
    session.flush()
    return AdmitResult(admitted=admitted, still_quarantined=still, scope_value=item.value)
