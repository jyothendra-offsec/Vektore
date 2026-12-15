"""Engagement timeline: when things happened, laid out across time by event type.

Events are taken only from rows whose timestamp is stable. Uploads, credential discoveries
and audited actions are recorded once and never rewritten. Confirmed CVE candidates are
preserved across the per-upload recompute, so their timestamp is stable too; low/medium
candidates and chains are wiped and rebuilt each upload, so they carry no meaningful "first
seen" time and are left off the timeline.
"""

from dataclasses import dataclass, field
from datetime import datetime

from sqlalchemy import func, select
from sqlalchemy.orm import Session

from vektore.storage.models import (
    AuditLog,
    Credential,
    CveCandidate,
    CveConfidence,
    Evidence,
    Fact,
)

# Lane order (top to bottom) and display labels.
LANES: list[tuple[str, str]] = [
    ("upload", "Uploads"),
    ("credential", "Credentials"),
    ("cve", "Confirmed CVEs"),
    ("action", "Actions"),
]


@dataclass
class TimelineEvent:
    when: datetime
    kind: str
    label: str
    pos: float = 0.0  # 0–100, horizontal position across the span


@dataclass
class Timeline:
    start: datetime | None = None
    end: datetime | None = None
    events: list[TimelineEvent] = field(default_factory=list)

    def lanes(self) -> list[tuple[str, str, list[TimelineEvent]]]:
        out = []
        for kind, title in LANES:
            lane = [e for e in self.events if e.kind == kind]
            lane.sort(key=lambda e: e.when)
            out.append((kind, title, lane))
        return out

    @property
    def chronological(self) -> list[TimelineEvent]:
        return sorted(self.events, key=lambda e: e.when)


def build_timeline(session: Session) -> Timeline:
    events: list[TimelineEvent] = []

    fact_counts = dict(
        session.execute(select(Fact.evidence_id, func.count()).group_by(Fact.evidence_id)).all()
    )
    for ev in session.scalars(select(Evidence)):
        parser = f" · {ev.parser_name}" if ev.parser_name else ""
        n = fact_counts.get(ev.id, 0)
        facts = f" · {n} fact{'s' if n != 1 else ''}" if n else ""
        events.append(
            TimelineEvent(ev.uploaded_at, "upload", f"{ev.original_filename}{parser}{facts}")
        )

    for cred in session.scalars(select(Credential)):
        label = f"{cred.username}@{cred.domain_name}" if cred.domain_name else cred.username
        events.append(TimelineEvent(cred.created_at, "credential", label))

    for cve in session.scalars(
        select(CveCandidate).where(CveCandidate.confidence == CveConfidence.CONFIRMED)
    ):
        events.append(TimelineEvent(cve.created_at, "cve", cve.cve_id))

    for log in session.scalars(select(AuditLog)):
        events.append(TimelineEvent(log.created_at, "action", log.action))

    if not events:
        return Timeline()

    start = min(e.when for e in events)
    end = max(e.when for e in events)
    span = (end - start).total_seconds()
    for e in events:
        if span <= 0:
            e.pos = 50.0
        else:
            e.pos = max(0.0, min(100.0, 100.0 * (e.when - start).total_seconds() / span))
    return Timeline(start=start, end=end, events=events)
