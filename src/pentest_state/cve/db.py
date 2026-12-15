"""The global CVE snapshot database: one SQLite file shared by every engagement.

This is a rebuildable lookup cache, not engagement state, so it is kept out of the
per-engagement databases and their Alembic history. The ``update`` command wipes and
repopulates these tables from fresh feed snapshots; nothing here is migrated.
"""

from datetime import UTC, datetime
from pathlib import Path

from sqlalchemy import Boolean, DateTime, Engine, Float, Index, Integer, String, Text, create_engine
from sqlalchemy.orm import DeclarativeBase, Mapped, mapped_column

CVE_DATA_DIRNAME = "cve-data"
CVE_DB_FILENAME = "cve.db"

# Snapshot source keys, also used as snapshot_meta primary keys.
SOURCE_KEV = "kev"
SOURCE_EPSS = "epss"
SOURCE_NVD = "nvd"
SOURCE_EXPLOITDB = "exploitdb"


def utcnow() -> datetime:
    return datetime.now(UTC).replace(tzinfo=None)


class CveBase(DeclarativeBase):
    pass


class CveEntry(CveBase):
    __tablename__ = "cve_entries"

    cve_id: Mapped[str] = mapped_column(String(32), primary_key=True)
    description: Mapped[str | None] = mapped_column(Text)
    published: Mapped[datetime | None] = mapped_column(DateTime)
    severity: Mapped[str | None] = mapped_column(String(16))
    cvss_score: Mapped[float | None] = mapped_column(Float)
    cvss_version: Mapped[str | None] = mapped_column(String(8))


class CveCpe(CveBase):
    """One vulnerable CPE applicability row for a CVE.

    ``vendor`` and ``product`` are split out of the CPE URI so matching can look up
    candidates by product without scanning. ``version`` is the CPE's own version field
    (``*`` when the row uses a range). The four range columns carry the inclusive/
    exclusive bounds exactly as NVD states them, because a bound's inclusivity changes
    whether a given version matches.
    """

    __tablename__ = "cve_cpes"
    __table_args__ = (Index("ix_cve_cpes_product", "vendor", "product"),)

    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    cve_id: Mapped[str] = mapped_column(String(32), index=True)
    cpe_uri: Mapped[str] = mapped_column(String(512))
    part: Mapped[str | None] = mapped_column(String(4))
    vendor: Mapped[str | None] = mapped_column(String(128))
    product: Mapped[str | None] = mapped_column(String(128))
    version: Mapped[str | None] = mapped_column(String(128))
    version_start: Mapped[str | None] = mapped_column(String(128))
    version_start_incl: Mapped[bool] = mapped_column(Boolean, default=False)
    version_end: Mapped[str | None] = mapped_column(String(128))
    version_end_incl: Mapped[bool] = mapped_column(Boolean, default=False)


class KevEntry(CveBase):
    __tablename__ = "kev_entries"

    cve_id: Mapped[str] = mapped_column(String(32), primary_key=True)
    date_added: Mapped[str | None] = mapped_column(String(32))
    due_date: Mapped[str | None] = mapped_column(String(32))


class EpssScore(CveBase):
    __tablename__ = "epss_scores"

    cve_id: Mapped[str] = mapped_column(String(32), primary_key=True)
    score: Mapped[float] = mapped_column(Float)
    percentile: Mapped[float | None] = mapped_column(Float)


class ExploitRef(CveBase):
    __tablename__ = "exploit_refs"

    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    cve_id: Mapped[str] = mapped_column(String(32), index=True)
    source: Mapped[str] = mapped_column(String(32))
    url: Mapped[str] = mapped_column(String(512))


class SnapshotMeta(CveBase):
    """One row per source, recording where a snapshot came from and how fresh it is."""

    __tablename__ = "snapshot_meta"

    source: Mapped[str] = mapped_column(String(32), primary_key=True)
    url: Mapped[str] = mapped_column(String(512))
    snapshot_date: Mapped[str | None] = mapped_column(String(32))
    fetched_at: Mapped[datetime] = mapped_column(DateTime, default=utcnow)
    row_count: Mapped[int] = mapped_column(Integer, default=0)


def cve_data_dir(data_dir: Path) -> Path:
    return Path(data_dir) / CVE_DATA_DIRNAME


def cve_db_path(data_dir: Path) -> Path:
    return cve_data_dir(data_dir) / CVE_DB_FILENAME


def open_cve_db(data_dir: Path, *, create: bool = True) -> Engine:
    """Open (and, by default, create) the CVE snapshot database."""
    path = cve_db_path(data_dir)
    if create:
        path.parent.mkdir(parents=True, exist_ok=True)
    engine = create_engine(f"sqlite:///{path.resolve().as_posix()}")
    if create:
        CveBase.metadata.create_all(engine)
    return engine


def cve_data_exists(data_dir: Path) -> bool:
    """True once a snapshot has been built (the file exists and has metadata)."""
    path = cve_db_path(data_dir)
    if not path.is_file():
        return False
    engine = create_engine(f"sqlite:///{path.resolve().as_posix()}")
    try:
        from sqlalchemy import inspect, select
        from sqlalchemy.orm import Session

        if not inspect(engine).has_table(SnapshotMeta.__tablename__):
            return False
        with Session(engine) as session:
            return session.scalar(select(SnapshotMeta).limit(1)) is not None
    finally:
        engine.dispose()
