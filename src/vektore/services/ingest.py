"""Turn parser records into rows. Resolves natural keys, applies the scope guard,
and attaches every fact to the evidence it came from."""

from collections.abc import Iterable
from dataclasses import asdict, dataclass, field
from datetime import datetime
from typing import Any

from sqlalchemy import select
from sqlalchemy.orm import Session

from vektore.parsers.base import (
    AccountRecord,
    AccountRef,
    AttemptRecord,
    CredentialRecord,
    CredentialRef,
    DomainRecord,
    DomainRef,
    EngagementRef,
    FactRecord,
    HostRecord,
    HostRef,
    Record,
    ServiceRecord,
    ServiceRef,
)
from vektore.services.scope import ScopeMatcher
from vektore.storage.models import (
    Account,
    AccountKind,
    Attempt,
    AttemptResult,
    AttemptSource,
    Credential,
    CredentialValidation,
    Domain,
    Engagement,
    EntityType,
    Evidence,
    Fact,
    Host,
    HostAlias,
    Quarantine,
    SecretType,
    Service,
    utcnow,
)


@dataclass
class IngestSummary:
    hosts_created: int = 0
    hosts_updated: int = 0
    services: int = 0
    facts: int = 0
    domains: int = 0
    accounts: int = 0
    credentials: int = 0
    attempts: int = 0
    quarantined: int = 0
    warnings: list[str] = field(default_factory=list)

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


def ingest_records(
    session: Session, evidence: Evidence, records: Iterable[Record], scope: ScopeMatcher
) -> IngestSummary:
    worker = _Ingest(session, evidence, scope)
    for record in records:
        worker.handle(record)
    return worker.summary


class _Ingest:
    def __init__(self, session: Session, evidence: Evidence, scope: ScopeMatcher) -> None:
        self.session = session
        self.evidence = evidence
        self.scope = scope
        self.summary = IngestSummary()
        self.out_of_scope: set[str] = set()

    def _observed(self, record: HostRecord | ServiceRecord | FactRecord) -> datetime:
        """When the tool saw it. Untimed records count as observed now."""
        if record.observed_at is None:
            return utcnow()
        return record.observed_at.replace(tzinfo=None)

    def handle(self, record: Record) -> None:
        match record:
            case HostRecord():
                self._host(record)
            case ServiceRecord():
                self._service(record)
            case FactRecord():
                self._fact(record)
            case DomainRecord():
                self._domain(record)
            case AccountRecord():
                self._account(record)
            case CredentialRecord():
                self._credential(record)
            case AttemptRecord():
                self._attempt(record)

    def _quarantine(self, record: Record, entity_type: EntityType, reason: str) -> None:
        self.session.add(
            Quarantine(
                evidence_id=self.evidence.id,
                locator=record.locator,
                entity_type=entity_type,
                payload=record.model_dump(mode="json"),
                reason=reason,
            )
        )
        self.summary.quarantined += 1

    def _host_reason(self, ref: HostRef) -> str:
        label = ref.label()
        if label in self.out_of_scope:
            return f"host {label} outside scope"
        return f"unknown host {label}"

    def _find_host(self, ref: HostRef) -> Host | None:
        if ref.ip:
            host = self.session.scalar(select(Host).where(Host.ip == ref.ip))
            if host is not None:
                return host
        if ref.name:
            alias = self.session.scalar(select(HostAlias).where(HostAlias.name == ref.name))
            if alias is not None:
                return alias.host
        return None

    def _host(self, record: HostRecord) -> None:
        names = [n.name for n in record.names]
        if not self.scope.host_in_scope(record.ip, names):
            self.out_of_scope.update([record.ip, *names] if record.ip else names)
            what = record.ip or names[0]
            self._quarantine(record, EntityType.HOST, f"host {what} outside scope")
            return

        host = self._find_host(HostRef(ip=record.ip)) if record.ip else None
        if host is None:
            for name in names:
                host = self._find_host(HostRef(name=name))
                if host is not None:
                    break
        if host is not None and record.ip and host.ip and host.ip != record.ip:
            host = None
        if host is None:
            host = Host(ip=record.ip)
            self.session.add(host)
            self.session.flush()
            self.summary.hosts_created += 1
        else:
            if record.ip and host.ip is None:
                host.ip = record.ip
            self.summary.hosts_updated += 1
        seen = self._observed(record)
        if host.last_seen is None or seen > host.last_seen:
            host.last_seen = seen

        for entry in record.names:
            existing = self.session.scalar(select(HostAlias).where(HostAlias.name == entry.name))
            if existing is None:
                self.session.add(HostAlias(host_id=host.id, name=entry.name, kind=entry.kind))
            elif existing.host_id != host.id:
                owner = existing.host.ip or "a name-only host"
                target = record.ip or "a name-only host"
                self.summary.warnings.append(
                    f"alias {entry.name} already belongs to {owner}; not moved to {target}"
                )
        self.session.flush()

    def _service(self, record: ServiceRecord) -> None:
        host = self._find_host(record.host)
        if host is None:
            self._quarantine(record, EntityType.SERVICE, self._host_reason(record.host))
            return
        service = self.session.scalar(
            select(Service).where(
                Service.host_id == host.id,
                Service.port == record.port,
                Service.proto == record.proto,
            )
        )
        seen = self._observed(record)
        if service is None:
            service = Service(
                host_id=host.id, port=record.port, proto=record.proto, state=record.state
            )
            self.session.add(service)
        if service.observed_at is None or seen >= service.observed_at:
            service.state = record.state
            service.observed_at = seen
            for attr in ("name", "product", "version"):
                value = getattr(record, attr)
                if value is not None:
                    setattr(service, attr, value)
        self.session.flush()
        self.summary.services += 1

    def _resolve_entity(self, ref: Any) -> tuple[EntityType, int] | str:
        """Return (type, id) or a quarantine reason."""
        match ref:
            case HostRef():
                host = self._find_host(ref)
                return (EntityType.HOST, host.id) if host else self._host_reason(ref)
            case ServiceRef():
                host = self._find_host(ref.host)
                if host is None:
                    return self._host_reason(ref.host)
                service = self.session.scalar(
                    select(Service).where(
                        Service.host_id == host.id,
                        Service.port == ref.port,
                        Service.proto == ref.proto,
                    )
                )
                return (
                    (EntityType.SERVICE, service.id)
                    if service
                    else f"unknown service {ref.label()}"
                )
            case DomainRef():
                domain = self.session.scalar(select(Domain).where(Domain.name == ref.name))
                return (EntityType.DOMAIN, domain.id) if domain else f"unknown domain {ref.name}"
            case AccountRef():
                account = self._find_account(ref.domain, ref.name, AccountKind(ref.account_kind))
                return (
                    (EntityType.ACCOUNT, account.id) if account else f"unknown account {ref.name}"
                )
            case EngagementRef():
                engagement = self.session.scalars(select(Engagement)).one()
                return (EntityType.ENGAGEMENT, engagement.id)
        return "unsupported entity reference"

    def _fact(self, record: FactRecord) -> None:
        resolved = self._resolve_entity(record.entity)
        if isinstance(resolved, str):
            self._quarantine(record, _entity_type_of(record.entity), resolved)
            return
        entity_type, entity_id = resolved
        duplicate = self.session.scalar(
            select(Fact).where(
                Fact.entity_type == entity_type,
                Fact.entity_id == entity_id,
                Fact.key == record.key,
                Fact.evidence_id == self.evidence.id,
                Fact.locator == record.locator,
            )
        )
        if duplicate is not None:
            return
        self.session.add(
            Fact(
                entity_type=entity_type,
                entity_id=entity_id,
                key=record.key,
                value=record.value,
                evidence_id=self.evidence.id,
                locator=record.locator,
                observed_at=self._observed(record),
            )
        )
        self.summary.facts += 1

    def _get_or_create_domain(self, name: str) -> Domain:
        domain = self.session.scalar(select(Domain).where(Domain.name == name))
        if domain is None:
            domain = Domain(name=name)
            self.session.add(domain)
            self.session.flush()
        return domain

    def _domain(self, record: DomainRecord) -> None:
        if not self.scope.name_in_scope(record.name):
            self._quarantine(record, EntityType.DOMAIN, f"domain {record.name} outside scope")
            return
        domain = self._get_or_create_domain(record.name)
        if record.netbios:
            domain.netbios = record.netbios.upper()
        if record.sid:
            domain.sid = record.sid
        self.summary.domains += 1

    def _find_account(
        self, domain_name: str | None, name: str, kind: AccountKind
    ) -> Account | None:
        query = select(Account).where(Account.name == name, Account.kind == kind)
        if domain_name:
            query = query.join(Domain).where(Domain.name == domain_name)
        else:
            query = query.where(Account.domain_id.is_(None))
        return self.session.scalar(query)

    def _account(self, record: AccountRecord) -> None:
        if record.domain and not self.scope.name_in_scope(record.domain):
            self._quarantine(record, EntityType.ACCOUNT, f"domain {record.domain} outside scope")
            return
        kind = AccountKind(record.kind)
        account = self._find_account(record.domain, record.name, kind)
        if account is None:
            domain_id = self._get_or_create_domain(record.domain).id if record.domain else None
            account = Account(domain_id=domain_id, name=record.name, kind=kind)
            self.session.add(account)
        if record.sid:
            account.sid = record.sid
        if record.host is not None:
            host = self._find_host(record.host)
            if host is None:
                self.summary.warnings.append(
                    f"account {record.name}: {self._host_reason(record.host)}; not linked"
                )
            else:
                account.host_id = host.id
        self.session.flush()
        self.summary.accounts += 1

    def _find_credential(self, ref: CredentialRef) -> Credential | None:
        return self.session.scalar(
            select(Credential).where(
                Credential.username == ref.username,
                Credential.domain_name.is_(ref.domain)
                if ref.domain is None
                else Credential.domain_name == ref.domain,
                Credential.secret_type == SecretType(ref.secret_type),
                Credential.secret.is_(None)
                if ref.secret is None
                else Credential.secret == ref.secret,
            )
        )

    def _credential(self, record: CredentialRecord) -> None:
        if record.domain and not self.scope.name_in_scope(record.domain):
            self._quarantine(record, EntityType.CREDENTIAL, f"domain {record.domain} outside scope")
            return
        credential = self._find_credential(record.ref())
        if credential is None:
            credential = Credential(
                username=record.username,
                domain_name=record.domain,
                secret_type=SecretType(record.secret_type),
                secret=record.secret,
            )
            self.session.add(credential)
        account = self._find_account(record.domain, record.username, AccountKind.USER)
        if account is not None:
            credential.account_id = account.id
        self.session.flush()
        self.summary.credentials += 1

    def _attempt(self, record: AttemptRecord) -> None:
        duplicate = self.session.scalar(
            select(Attempt).where(
                Attempt.tool == record.tool,
                Attempt.target == record.target,
                Attempt.technique == record.technique,
                Attempt.evidence_id == self.evidence.id,
                Attempt.locator == record.locator,
            )
        )
        if duplicate is not None:
            return
        host = self._find_host(record.host) if record.host else None
        if record.host is not None and host is None:
            self._quarantine(record, EntityType.HOST, self._host_reason(record.host))
            return
        when = (record.timestamp or utcnow()).replace(tzinfo=None)
        credential = self._credential_for_attempt(record, host, when)
        ref = record.credential
        self.session.add(
            Attempt(
                tool=record.tool,
                target=record.target,
                technique=record.technique,
                result=AttemptResult(record.result),
                source=AttemptSource.PARSED,
                username=ref.username if ref else None,
                domain_name=ref.domain if ref else None,
                secret_type=SecretType(ref.secret_type) if ref else None,
                host_id=host.id if host else None,
                credential_id=credential.id if credential else None,
                evidence_id=self.evidence.id,
                locator=record.locator,
                note=record.note,
                timestamp=when,
            )
        )
        self.summary.attempts += 1

    def _credential_for_attempt(
        self, record: AttemptRecord, host: Host | None, when: datetime
    ) -> Credential | None:
        """Success stores the credential and where it worked. Failure stores nothing secret
        and only links an existing credential for the same user."""
        ref = record.credential
        if ref is None:
            return None
        if record.result != "success":
            return self._link_failed(ref)
        credential = self._find_credential(ref)
        if credential is None:
            credential = Credential(
                username=ref.username,
                domain_name=ref.domain,
                secret_type=SecretType(ref.secret_type),
                secret=ref.secret,
            )
            account = self._find_account(ref.domain, ref.username, AccountKind.USER)
            if account is not None:
                credential.account_id = account.id
            self.session.add(credential)
            self.session.flush()
            self.summary.credentials += 1
        if host is not None:
            validation = self.session.scalar(
                select(CredentialValidation).where(
                    CredentialValidation.credential_id == credential.id,
                    CredentialValidation.host_id == host.id,
                )
            )
            if validation is None:
                self.session.add(
                    CredentialValidation(
                        credential_id=credential.id,
                        host_id=host.id,
                        first_seen=when,
                        last_seen=when,
                    )
                )
            elif when > validation.last_seen:
                validation.last_seen = when
            self.session.flush()
        return credential

    def _link_failed(self, ref: CredentialRef) -> Credential | None:
        """Link a failed attempt to a stored credential only when the attempted secret
        equals the stored one. The attempted secret is compared here and never stored."""
        if not ref.secret:
            return None
        query = select(Credential).where(
            Credential.username == ref.username,
            Credential.secret_type == SecretType(ref.secret_type),
            Credential.secret == ref.secret,
        )
        if ref.domain is None:
            query = query.where(Credential.domain_name.is_(None))
        else:
            query = query.where(Credential.domain_name == ref.domain)
        return self.session.scalar(query.order_by(Credential.id))


def _entity_type_of(ref: Any) -> EntityType:
    return EntityType(ref.kind)
