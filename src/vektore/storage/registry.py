"""One SQLite database per engagement, opened on demand and migrated on first open."""

import ipaddress
import re
import threading
from dataclasses import dataclass, field
from datetime import datetime
from pathlib import Path

from sqlalchemy import Engine, create_engine, event, select
from sqlalchemy.orm import Session, selectinload

from vektore.storage.migrate import upgrade_to_head
from vektore.storage.models import Engagement, ScopeEntry, ScopeKind

SLUG_RE = re.compile(r"^[a-z0-9-]{1,64}$")
DB_FILENAME = "engagement.db"
EVIDENCE_DIRNAME = "evidence"


class InvalidSlugError(ValueError):
    pass


@dataclass(frozen=True)
class ScopeItem:
    kind: str
    value: str


@dataclass(frozen=True)
class EngagementInfo:
    slug: str
    name: str
    created_at: datetime
    scope: list[ScopeItem] = field(default_factory=list)


def validate_slug(slug: str) -> str:
    if not SLUG_RE.fullmatch(slug):
        raise InvalidSlugError(f"invalid engagement slug: {slug!r}")
    return slug


def engagement_dir(data_dir: Path, slug: str) -> Path:
    return Path(data_dir) / validate_slug(slug)


def _db_path(directory: Path) -> Path:
    return directory / DB_FILENAME


_engines: dict[Path, Engine] = {}
_lock = threading.Lock()


def _make_engine(db_path: Path) -> Engine:
    engine = create_engine(f"sqlite:///{db_path.resolve().as_posix()}")

    @event.listens_for(engine, "connect")
    def _set_pragmas(dbapi_connection, _record) -> None:  # noqa: ANN001
        cursor = dbapi_connection.cursor()
        cursor.execute("PRAGMA journal_mode=WAL")
        cursor.execute("PRAGMA foreign_keys=ON")
        cursor.close()

    return engine


def get_engine(data_dir: Path, slug: str) -> Engine:
    """Return the cached engine for an engagement, migrating the file on first open."""
    db_path = _db_path(engagement_dir(data_dir, slug)).resolve()
    with _lock:
        engine = _engines.get(db_path)
        if engine is not None:
            return engine
        if not db_path.is_file():
            raise FileNotFoundError(f"no engagement database at {db_path}")
        engine = _make_engine(db_path)
        upgrade_to_head(engine)
        _engines[db_path] = engine
        return engine


def reset_engine_cache() -> None:
    with _lock:
        for engine in _engines.values():
            engine.dispose()
        _engines.clear()


def classify_scope_entry(value: str) -> ScopeItem:
    value = value.strip()
    try:
        network = ipaddress.ip_network(value, strict=False)
    except ValueError:
        return ScopeItem(kind=ScopeKind.DOMAIN.value, value=value.lower().rstrip("."))
    return ScopeItem(kind=ScopeKind.CIDR.value, value=str(network))


def create_engagement(data_dir: Path, slug: str, name: str, scope: list[str]) -> EngagementInfo:
    items = list(dict.fromkeys(classify_scope_entry(v) for v in scope if v.strip()))
    if not items:
        raise ValueError("an engagement needs at least one scope entry (CIDR or domain)")
    directory = engagement_dir(data_dir, slug)
    directory.mkdir(parents=True, exist_ok=False)
    (directory / EVIDENCE_DIRNAME).mkdir()
    _db_path(directory).touch()
    engine = get_engine(data_dir, slug)
    with Session(engine) as session, session.begin():
        row = Engagement(slug=slug, name=name)
        for item in items:
            row.scope.append(ScopeEntry(kind=ScopeKind(item.kind), value=item.value))
        session.add(row)
    return load_engagement(data_dir, slug)


def _to_info(row: Engagement) -> EngagementInfo:
    return EngagementInfo(
        slug=row.slug,
        name=row.name,
        created_at=row.created_at,
        scope=[ScopeItem(kind=e.kind.value, value=e.value) for e in row.scope],
    )


def load_engagement(data_dir: Path, slug: str) -> EngagementInfo:
    engine = get_engine(data_dir, slug)
    with Session(engine) as session:
        row = session.scalars(select(Engagement).options(selectinload(Engagement.scope))).one()
        return _to_info(row)


def list_engagements(data_dir: Path) -> list[EngagementInfo]:
    data_dir = Path(data_dir)
    if not data_dir.is_dir():
        return []
    found: list[EngagementInfo] = []
    for child in sorted(data_dir.iterdir()):
        if child.is_dir() and SLUG_RE.fullmatch(child.name) and _db_path(child).is_file():
            found.append(load_engagement(data_dir, child.name))
    return found
