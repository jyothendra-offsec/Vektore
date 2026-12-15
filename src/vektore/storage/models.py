"""SQLAlchemy models. One database file holds exactly one engagement."""

import enum
from datetime import UTC, datetime
from typing import Any

from sqlalchemy import (
    JSON,
    Boolean,
    DateTime,
    Enum,
    Float,
    ForeignKey,
    Index,
    Integer,
    String,
    Text,
    UniqueConstraint,
)
from sqlalchemy.orm import DeclarativeBase, Mapped, mapped_column, relationship


def utcnow() -> datetime:
    """Naive UTC timestamp. SQLite has no timezone type, so every stored time is UTC."""
    return datetime.now(UTC).replace(tzinfo=None)


class Base(DeclarativeBase):
    type_annotation_map = {dict[str, Any]: JSON, list[Any]: JSON}


def str_enum(enum_cls: type[enum.Enum]) -> Enum:
    return Enum(
        enum_cls, native_enum=False, length=32, values_callable=lambda e: [m.value for m in e]
    )


class ScopeKind(enum.StrEnum):
    CIDR = "cidr"
    DOMAIN = "domain"


class EntityType(enum.StrEnum):
    ENGAGEMENT = "engagement"
    HOST = "host"
    SERVICE = "service"
    DOMAIN = "domain"
    ACCOUNT = "account"
    CREDENTIAL = "credential"


class AccountKind(enum.StrEnum):
    USER = "user"
    GROUP = "group"
    COMPUTER = "computer"


class SecretType(enum.StrEnum):
    PASSWORD = "password"  # noqa: S105
    NTLM = "ntlm"
    AES = "aes"
    HASH = "hash"
    TICKET = "ticket"
    SSH_KEY = "ssh_key"
    NONE = "none"


class AttemptResult(enum.StrEnum):
    SUCCESS = "success"
    FAIL = "fail"
    UNTESTED = "untested"


class AttemptSource(enum.StrEnum):
    PARSED = "parsed"
    USER = "user"


class QuarantineStatus(enum.StrEnum):
    PENDING = "pending"
    ADMITTED = "admitted"
    DISCARDED = "discarded"


class WaiverStatus(enum.StrEnum):
    DONE_ELSEWHERE = "done_elsewhere"
    NOT_APPLICABLE = "not_applicable"


class CveConfidence(enum.StrEnum):
    LOW = "low"
    MEDIUM = "medium"
    CONFIRMED = "confirmed"


class Engagement(Base):
    """Exactly one row per database file."""

    __tablename__ = "engagement"

    id: Mapped[int] = mapped_column(primary_key=True)
    slug: Mapped[str] = mapped_column(String(64), unique=True)
    name: Mapped[str] = mapped_column(String(200))
    created_at: Mapped[datetime] = mapped_column(DateTime, default=utcnow)

    scope: Mapped[list["ScopeEntry"]] = relationship(
        back_populates="engagement", cascade="all, delete-orphan", order_by="ScopeEntry.id"
    )


class ScopeEntry(Base):
    __tablename__ = "scope_entries"
    __table_args__ = (UniqueConstraint("kind", "value"),)

    id: Mapped[int] = mapped_column(primary_key=True)
    engagement_id: Mapped[int] = mapped_column(ForeignKey("engagement.id", ondelete="CASCADE"))
    kind: Mapped[ScopeKind] = mapped_column(str_enum(ScopeKind))
    value: Mapped[str] = mapped_column(String(255))

    engagement: Mapped[Engagement] = relationship(back_populates="scope")


class Evidence(Base):
    """A raw uploaded file, stored on disk under its sha256."""

    __tablename__ = "evidence"

    id: Mapped[int] = mapped_column(primary_key=True)
    sha256: Mapped[str] = mapped_column(String(64), unique=True)
    original_filename: Mapped[str] = mapped_column(String(255))
    size: Mapped[int] = mapped_column(Integer)
    content_type: Mapped[str | None] = mapped_column(String(100))
    parser_name: Mapped[str | None] = mapped_column(String(64))
    uploaded_at: Mapped[datetime] = mapped_column(DateTime, default=utcnow)


class Host(Base):
    """Keyed by IP. A host with ip NULL is known only by name (see HostAlias)."""

    __tablename__ = "hosts"

    id: Mapped[int] = mapped_column(primary_key=True)
    ip: Mapped[str | None] = mapped_column(String(45), unique=True)
    created_at: Mapped[datetime] = mapped_column(DateTime, default=utcnow)
    last_seen: Mapped[datetime | None] = mapped_column(DateTime)

    aliases: Mapped[list["HostAlias"]] = relationship(
        back_populates="host", cascade="all, delete-orphan"
    )
    services: Mapped[list["Service"]] = relationship(
        back_populates="host", cascade="all, delete-orphan"
    )


class HostAlias(Base):
    __tablename__ = "host_aliases"

    id: Mapped[int] = mapped_column(primary_key=True)
    host_id: Mapped[int] = mapped_column(ForeignKey("hosts.id", ondelete="CASCADE"))
    name: Mapped[str] = mapped_column(String(255), unique=True)
    kind: Mapped[str] = mapped_column(String(16))

    host: Mapped[Host] = relationship(back_populates="aliases")


class Service(Base):
    __tablename__ = "services"
    __table_args__ = (UniqueConstraint("host_id", "port", "proto"),)

    id: Mapped[int] = mapped_column(primary_key=True)
    host_id: Mapped[int] = mapped_column(ForeignKey("hosts.id", ondelete="CASCADE"))
    port: Mapped[int] = mapped_column(Integer)
    proto: Mapped[str] = mapped_column(String(8))
    state: Mapped[str] = mapped_column(String(16))
    name: Mapped[str | None] = mapped_column(String(64))
    product: Mapped[str | None] = mapped_column(String(255))
    version: Mapped[str | None] = mapped_column(String(255))
    observed_at: Mapped[datetime | None] = mapped_column(DateTime)

    host: Mapped[Host] = relationship(back_populates="services")


class Domain(Base):
    __tablename__ = "domains"

    id: Mapped[int] = mapped_column(primary_key=True)
    name: Mapped[str] = mapped_column(String(255), unique=True)
    netbios: Mapped[str | None] = mapped_column(String(15))
    sid: Mapped[str | None] = mapped_column(String(64))

    accounts: Mapped[list["Account"]] = relationship(back_populates="domain")


class Account(Base):
    """A directory object: user, group or computer account."""

    __tablename__ = "accounts"
    __table_args__ = (UniqueConstraint("domain_id", "name", "kind"),)

    id: Mapped[int] = mapped_column(primary_key=True)
    domain_id: Mapped[int | None] = mapped_column(ForeignKey("domains.id", ondelete="SET NULL"))
    name: Mapped[str] = mapped_column(String(255))
    kind: Mapped[AccountKind] = mapped_column(str_enum(AccountKind))
    sid: Mapped[str | None] = mapped_column(String(64))
    host_id: Mapped[int | None] = mapped_column(ForeignKey("hosts.id", ondelete="SET NULL"))

    domain: Mapped[Domain | None] = relationship(back_populates="accounts")


class Credential(Base):
    __tablename__ = "credentials"
    __table_args__ = (UniqueConstraint("username", "domain_name", "secret_type", "secret"),)

    id: Mapped[int] = mapped_column(primary_key=True)
    account_id: Mapped[int | None] = mapped_column(ForeignKey("accounts.id", ondelete="SET NULL"))
    username: Mapped[str] = mapped_column(String(255))
    domain_name: Mapped[str | None] = mapped_column(String(255))
    secret_type: Mapped[SecretType] = mapped_column(str_enum(SecretType))
    secret: Mapped[str | None] = mapped_column(Text)
    created_at: Mapped[datetime] = mapped_column(DateTime, default=utcnow)

    validations: Mapped[list["CredentialValidation"]] = relationship(
        back_populates="credential", cascade="all, delete-orphan"
    )


class CredentialValidation(Base):
    """A host on which a credential was seen to work."""

    __tablename__ = "credential_validations"
    __table_args__ = (UniqueConstraint("credential_id", "host_id"),)

    id: Mapped[int] = mapped_column(primary_key=True)
    credential_id: Mapped[int] = mapped_column(ForeignKey("credentials.id", ondelete="CASCADE"))
    host_id: Mapped[int] = mapped_column(ForeignKey("hosts.id", ondelete="CASCADE"))
    first_seen: Mapped[datetime] = mapped_column(DateTime, default=utcnow)
    last_seen: Mapped[datetime] = mapped_column(DateTime, default=utcnow)

    credential: Mapped[Credential] = relationship(back_populates="validations")
    host: Mapped[Host] = relationship()


class Fact(Base):
    """A typed key/value on any entity. Every fact points at the evidence it came from.

    observed_at is when the tool saw it, taken from the tool output when it says, and
    otherwise the upload time. The current value of a key is the fact with the newest
    observed_at, not the one uploaded last.
    """

    __tablename__ = "facts"
    __table_args__ = (Index("ix_facts_entity_key", "entity_type", "entity_id", "key"),)

    id: Mapped[int] = mapped_column(primary_key=True)
    entity_type: Mapped[EntityType] = mapped_column(str_enum(EntityType))
    entity_id: Mapped[int] = mapped_column(Integer)
    key: Mapped[str] = mapped_column(String(128))
    value: Mapped[Any] = mapped_column(JSON, nullable=True)
    evidence_id: Mapped[int] = mapped_column(ForeignKey("evidence.id", ondelete="RESTRICT"))
    locator: Mapped[str | None] = mapped_column(String(255))
    observed_at: Mapped[datetime] = mapped_column(DateTime, default=utcnow)
    created_at: Mapped[datetime] = mapped_column(DateTime, default=utcnow)

    evidence: Mapped[Evidence] = relationship()


class Attempt(Base):
    """Something the tester tried, parsed from tool output or entered by hand.

    username, domain_name and secret_type say who was tried even when no credential
    row exists. A failed secret is never stored anywhere.
    """

    __tablename__ = "attempts"

    id: Mapped[int] = mapped_column(primary_key=True)
    tool: Mapped[str] = mapped_column(String(64))
    target: Mapped[str] = mapped_column(String(255))
    technique: Mapped[str] = mapped_column(String(128))
    result: Mapped[AttemptResult] = mapped_column(str_enum(AttemptResult))
    source: Mapped[AttemptSource] = mapped_column(str_enum(AttemptSource))
    username: Mapped[str | None] = mapped_column(String(255))
    domain_name: Mapped[str | None] = mapped_column(String(255))
    secret_type: Mapped[SecretType | None] = mapped_column(str_enum(SecretType))
    host_id: Mapped[int | None] = mapped_column(ForeignKey("hosts.id", ondelete="SET NULL"))
    credential_id: Mapped[int | None] = mapped_column(
        ForeignKey("credentials.id", ondelete="SET NULL")
    )
    evidence_id: Mapped[int | None] = mapped_column(ForeignKey("evidence.id", ondelete="RESTRICT"))
    locator: Mapped[str | None] = mapped_column(String(255))
    note: Mapped[str | None] = mapped_column(Text)
    timestamp: Mapped[datetime] = mapped_column(DateTime, default=utcnow)

    evidence: Mapped[Evidence | None] = relationship()


class Quarantine(Base):
    """A parsed record that fell outside scope, held for review."""

    __tablename__ = "quarantine"

    id: Mapped[int] = mapped_column(primary_key=True)
    evidence_id: Mapped[int] = mapped_column(ForeignKey("evidence.id", ondelete="RESTRICT"))
    locator: Mapped[str | None] = mapped_column(String(255))
    entity_type: Mapped[EntityType] = mapped_column(str_enum(EntityType))
    payload: Mapped[dict[str, Any]] = mapped_column(JSON)
    reason: Mapped[str] = mapped_column(String(255))
    status: Mapped[QuarantineStatus] = mapped_column(
        str_enum(QuarantineStatus), default=QuarantineStatus.PENDING
    )
    created_at: Mapped[datetime] = mapped_column(DateTime, default=utcnow)

    evidence: Mapped[Evidence] = relationship()


class AuditLog(Base):
    """Sensitive actions the user took, such as revealing a credential."""

    __tablename__ = "audit_log"

    id: Mapped[int] = mapped_column(primary_key=True)
    action: Mapped[str] = mapped_column(String(64))
    entity_type: Mapped[EntityType | None] = mapped_column(str_enum(EntityType))
    entity_id: Mapped[int | None] = mapped_column(Integer)
    detail: Mapped[dict[str, Any] | None] = mapped_column(JSON)
    created_at: Mapped[datetime] = mapped_column(DateTime, default=utcnow)


class Waiver(Base):
    """A decision to set a finding aside, with a reason, recorded in the audit log.

    Findings are computed each run, so a waiver is matched by rule id, the finding's
    entity type, and a stable entity reference (the entity's id, or its label when it
    has no row, such as an engagement- or principal-scoped finding).
    """

    __tablename__ = "waivers"
    __table_args__ = (UniqueConstraint("rule_id", "entity_type", "entity_ref"),)

    id: Mapped[int] = mapped_column(primary_key=True)
    rule_id: Mapped[str] = mapped_column(String(64))
    entity_type: Mapped[str] = mapped_column(String(32))
    entity_ref: Mapped[str] = mapped_column(String(255))
    status: Mapped[WaiverStatus] = mapped_column(str_enum(WaiverStatus))
    reason: Mapped[str] = mapped_column(Text)
    created_at: Mapped[datetime] = mapped_column(DateTime, default=utcnow)


class CveCandidate(Base):
    """A CVE matched to a host or service, with its confidence tier.

    The ranking signals (CVSS, EPSS, KEV, exploit) and description are snapshotted onto
    the row from the global CVE database at match time, so this per-engagement table is
    self-contained: the candidates page and the report never reach across into the
    shared CVE file. ``confidence`` is low/medium until a user attaches verification
    evidence, which promotes it to confirmed. Only confirmed candidates reach the report.
    """

    __tablename__ = "cve_candidates"
    __table_args__ = (UniqueConstraint("cve_id", "host_id", "service_id"),)

    id: Mapped[int] = mapped_column(primary_key=True)
    cve_id: Mapped[str] = mapped_column(String(32))
    host_id: Mapped[int | None] = mapped_column(ForeignKey("hosts.id", ondelete="CASCADE"))
    service_id: Mapped[int | None] = mapped_column(ForeignKey("services.id", ondelete="CASCADE"))
    confidence: Mapped[CveConfidence] = mapped_column(str_enum(CveConfidence))
    cvss_score: Mapped[float | None] = mapped_column(Float)
    severity: Mapped[str | None] = mapped_column(String(16))
    epss_score: Mapped[float | None] = mapped_column(Float)
    kev: Mapped[bool] = mapped_column(Boolean, default=False)
    exploit: Mapped[bool] = mapped_column(Boolean, default=False)
    description: Mapped[str | None] = mapped_column(Text)
    matched_cpe: Mapped[str | None] = mapped_column(String(512))
    evidence_id: Mapped[int | None] = mapped_column(ForeignKey("evidence.id", ondelete="RESTRICT"))
    created_at: Mapped[datetime] = mapped_column(DateTime, default=utcnow)

    evidence: Mapped["Evidence | None"] = relationship()


class Chain(Base):
    """A lateral-movement pivot path, recomputed on each upload.

    A step is a credential that validates on a host; the next step is a credential of an
    account located on that host (``account.host_id``). ``path`` is a snapshot list of
    steps, so the table is self-contained and simply rebuilt each time, like candidates.
    """

    __tablename__ = "chains"

    id: Mapped[int] = mapped_column(primary_key=True)
    length: Mapped[int] = mapped_column(Integer)
    reaches_dc: Mapped[bool] = mapped_column(Boolean, default=False)
    reaches_admin: Mapped[bool] = mapped_column(Boolean, default=False)
    path: Mapped[list[Any]] = mapped_column(JSON)
    created_at: Mapped[datetime] = mapped_column(DateTime, default=utcnow)


class AttackPath(Base):
    """A ranked attack path from an entry point to a high-value target.

    Computed over the unified graph (credentials, hosts, CVE candidates, admin/DC facts,
    same-subnet reachability) by a weighted shortest-path search, recomputed on each upload
    and stored whole like chains and candidates. ``steps`` is a snapshot list of edges.
    """

    __tablename__ = "attack_paths"

    id: Mapped[int] = mapped_column(primary_key=True)
    target_label: Mapped[str] = mapped_column(String(255))
    target_kind: Mapped[str] = mapped_column(String(16))
    length: Mapped[int] = mapped_column(Integer)
    weight: Mapped[float] = mapped_column(Float)
    reaches_dc: Mapped[bool] = mapped_column(Boolean, default=False)
    reaches_admin: Mapped[bool] = mapped_column(Boolean, default=False)
    kind: Mapped[str] = mapped_column(String(16), default="impact")
    steps: Mapped[list[Any]] = mapped_column(JSON)
    created_at: Mapped[datetime] = mapped_column(DateTime, default=utcnow)
