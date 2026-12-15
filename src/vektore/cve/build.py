"""Build and inspect the CVE snapshot: the ``update`` and ``status`` operations.

``update`` fetches every feed and parses it fully in memory before the database is
touched; only once all four succeed does it wipe and repopulate the tables in a single
transaction, so a failed download never leaves a half-updated snapshot. Re-running it
is idempotent: the tables are rebuilt from scratch each time.
"""

from collections.abc import Callable
from dataclasses import dataclass, field
from datetime import datetime
from pathlib import Path

from sqlalchemy import delete, select
from sqlalchemy.orm import Session

from vektore.cve import sources
from vektore.cve.db import (
    SOURCE_EPSS,
    SOURCE_EXPLOITDB,
    SOURCE_KEV,
    SOURCE_NVD,
    CveCpe,
    CveEntry,
    EpssScore,
    ExploitRef,
    KevEntry,
    SnapshotMeta,
    open_cve_db,
    utcnow,
)
from vektore.cve.sources import Fetcher

EPSS_SHIFT_THRESHOLD = 0.1
STALE_DAYS = {SOURCE_KEV: 7, SOURCE_EPSS: 7, SOURCE_NVD: 30, SOURCE_EXPLOITDB: 30}


@dataclass
class UpdateResult:
    counts: dict[str, int] = field(default_factory=dict)
    snapshot_dates: dict[str, str | None] = field(default_factory=dict)
    new_cves: int = 0
    new_kev: int = 0
    epss_shifts: int = 0

    def summary(self) -> str:
        lines = [
            "CVE snapshot updated.",
            f"  CVE entries:  {self.counts.get(SOURCE_NVD, 0)} ({self.new_cves} new)",
            f"  KEV entries:  {self.counts.get(SOURCE_KEV, 0)} ({self.new_kev} newly listed)",
            f"  EPSS scores:  {self.counts.get(SOURCE_EPSS, 0)} ({self.epss_shifts} shifted)",
            f"  Exploit refs: {self.counts.get(SOURCE_EXPLOITDB, 0)}",
        ]
        return "\n".join(lines)


def fetch_nvd_all(
    get: Fetcher, *, page_size: int = sources.NVD_PAGE_SIZE, pause: Callable[[], None] | None = None
) -> tuple[str | None, list[sources.CveRow]]:
    """Page through the NVD API until every result has been collected."""
    start = 0
    gathered: list[sources.CveRow] = []
    timestamp: str | None = None
    while True:
        url = f"{sources.NVD_URL}?resultsPerPage={page_size}&startIndex={start}"
        total, timestamp, rows = sources.parse_nvd_page(get(url))
        gathered.extend(rows)
        start += page_size
        if start >= total or not rows:
            break
        if pause is not None:
            pause()
    return timestamp, gathered


def _existing_state(session: Session) -> tuple[set[str], set[str], dict[str, float]]:
    old_cves = set(session.scalars(select(CveEntry.cve_id)))
    old_kev = set(session.scalars(select(KevEntry.cve_id)))
    old_epss = dict(session.execute(select(EpssScore.cve_id, EpssScore.score)).all())
    return old_cves, old_kev, old_epss


def update(
    data_dir: Path,
    *,
    get: Fetcher = sources.https_get,
    nvd_page_size: int = sources.NVD_PAGE_SIZE,
    nvd_pause: Callable[[], None] | None = None,
) -> UpdateResult:
    """Download fresh snapshots and rebuild the lookup tables. Idempotent."""
    # Fetch and validate everything first; a failure here leaves the DB untouched.
    kev_date, kev_rows = sources.parse_kev(get(sources.KEV_URL))
    epss_date, epss_rows = sources.parse_epss(get(sources.EPSS_URL))
    exploit_rows = sources.parse_exploitdb(get(sources.EXPLOITDB_URL))
    nvd_date, cve_rows = fetch_nvd_all(get, page_size=nvd_page_size, pause=nvd_pause)

    now = utcnow()
    engine = open_cve_db(data_dir)
    with Session(engine) as session, session.begin():
        old_cves, old_kev, old_epss = _existing_state(session)

        for model in (CveEntry, CveCpe, KevEntry, EpssScore, ExploitRef, SnapshotMeta):
            session.execute(delete(model))

        session.add_all(
            CveEntry(
                cve_id=r.cve_id,
                description=r.description,
                published=r.published,
                severity=r.severity,
                cvss_score=r.cvss_score,
                cvss_version=r.cvss_version,
            )
            for r in cve_rows
        )
        session.add_all(
            CveCpe(
                cve_id=r.cve_id,
                cpe_uri=c.cpe_uri,
                part=c.part,
                vendor=c.vendor,
                product=c.product,
                version=c.version,
                version_start=c.version_start,
                version_start_incl=c.version_start_incl,
                version_end=c.version_end,
                version_end_incl=c.version_end_incl,
            )
            for r in cve_rows
            for c in r.cpes
        )
        session.add_all(
            KevEntry(cve_id=r.cve_id, date_added=r.date_added, due_date=r.due_date)
            for r in kev_rows
        )
        session.add_all(
            EpssScore(cve_id=r.cve_id, score=r.score, percentile=r.percentile) for r in epss_rows
        )
        session.add_all(
            ExploitRef(cve_id=r.cve_id, source=r.source, url=r.url) for r in exploit_rows
        )

        meta = [
            (SOURCE_NVD, sources.NVD_URL, nvd_date, len(cve_rows)),
            (SOURCE_KEV, sources.KEV_URL, kev_date, len(kev_rows)),
            (SOURCE_EPSS, sources.EPSS_URL, epss_date, len(epss_rows)),
            (SOURCE_EXPLOITDB, sources.EXPLOITDB_URL, None, len(exploit_rows)),
        ]
        for source, url, snapshot_date, count in meta:
            session.add(
                SnapshotMeta(
                    source=source,
                    url=url,
                    snapshot_date=snapshot_date,
                    fetched_at=now,
                    row_count=count,
                )
            )

        new_cve_ids = {r.cve_id for r in cve_rows}
        new_kev_ids = {r.cve_id for r in kev_rows}
        shifts = sum(
            1
            for r in epss_rows
            if r.cve_id in old_epss and abs(r.score - old_epss[r.cve_id]) >= EPSS_SHIFT_THRESHOLD
        )
        result = UpdateResult(
            counts={
                SOURCE_NVD: len(cve_rows),
                SOURCE_KEV: len(kev_rows),
                SOURCE_EPSS: len(epss_rows),
                SOURCE_EXPLOITDB: len(exploit_rows),
            },
            snapshot_dates={
                SOURCE_NVD: nvd_date,
                SOURCE_KEV: kev_date,
                SOURCE_EPSS: epss_date,
            },
            new_cves=len(new_cve_ids - old_cves),
            new_kev=len(new_kev_ids - old_kev),
            epss_shifts=shifts,
        )
    engine.dispose()
    return result


@dataclass
class SourceStatus:
    source: str
    url: str
    snapshot_date: str | None
    fetched_at: datetime
    age_days: int
    stale: bool


@dataclass
class StatusResult:
    exists: bool
    sources: list[SourceStatus] = field(default_factory=list)

    @property
    def any_stale(self) -> bool:
        return any(s.stale for s in self.sources)

    def summary(self) -> str:
        if not self.exists:
            return "No CVE data. Run `python -m vektore.cve update` to download it."
        lines = ["CVE snapshot status:"]
        for s in self.sources:
            flag = "  STALE" if s.stale else ""
            snap = s.snapshot_date or "?"
            lines.append(f"  {s.source:10} snapshot {snap}  fetched {s.age_days}d ago{flag}")
        return "\n".join(lines)


def status(data_dir: Path, *, now: datetime | None = None) -> StatusResult:
    """Report each snapshot's date and whether it has gone stale."""
    from vektore.cve.db import cve_data_exists

    if not cve_data_exists(data_dir):
        return StatusResult(exists=False)
    now = now or utcnow()
    engine = open_cve_db(data_dir, create=False)
    try:
        with Session(engine) as session:
            rows = session.scalars(select(SnapshotMeta).order_by(SnapshotMeta.source)).all()
            statuses = []
            for row in rows:
                age = (now - row.fetched_at).days
                statuses.append(
                    SourceStatus(
                        source=row.source,
                        url=row.url,
                        snapshot_date=row.snapshot_date,
                        fetched_at=row.fetched_at,
                        age_days=age,
                        stale=age > STALE_DAYS.get(row.source, 30),
                    )
                )
    finally:
        engine.dispose()
    return StatusResult(exists=True, sources=statuses)
