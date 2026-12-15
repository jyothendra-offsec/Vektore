"""The fixed predicate set a coverage rule may use. No eval, no code in YAML.

Each predicate is registered under a name namespaced by the entity scope it runs on
(host.*, engagement.*, credential.*, account.*, domain.*, service.*). A rule of a given
scope may only use predicates of that scope. Adding a predicate is one function here.
"""

from collections.abc import Callable
from dataclasses import dataclass
from datetime import datetime
from typing import Any

from pydantic import BaseModel, Field, TypeAdapter
from sqlalchemy import select
from sqlalchemy.orm import Session

from vektore.storage.models import (
    Attempt,
    AttemptResult,
    Credential,
    Domain,
    EntityType,
    Evidence,
    Host,
    Service,
)
from vektore.storage.queries import current_facts

SCOPES = ("host", "service", "engagement", "credential", "principal", "domain")


class KeyValue(BaseModel):
    key: str
    value: Any = None


class Window(BaseModel):
    count: int = Field(ge=2)
    minutes: int = Field(ge=1)


class TechniqueMatch(BaseModel):
    technique_contains: str = Field(min_length=1)


@dataclass(frozen=True)
class Predicate:
    name: str
    scope: str
    adapter: TypeAdapter
    func: Callable[["MatchContext", Any, Any], bool]


PREDICATES: dict[str, Predicate] = {}


def predicate(name: str, arg_type: Any) -> Callable:  # noqa: ANN401
    scope = name.split(".", 1)[0]
    if scope not in SCOPES:
        raise ValueError(f"predicate {name} has an unknown scope")
    adapter = TypeAdapter(arg_type)

    def register(func: Callable[["MatchContext", Any, Any], bool]) -> Callable:
        PREDICATES[name] = Predicate(name=name, scope=scope, adapter=adapter, func=func)
        return func

    return register


@dataclass(frozen=True)
class EvidenceHit:
    sha256: str
    locator: str | None
    fact_key: str


class MatchContext:
    """Shared, lightly cached access to the model for one evaluation run.

    While a rule is evaluated against one entity, fact predicates record the evidence
    that satisfied them in ``hits``; the matcher reads them to link a finding to its
    evidence. ``hits`` is reset by the matcher before each entity.
    """

    def __init__(self, session: Session) -> None:
        self.session = session
        self._hosts: list[Host] | None = None
        self._parsers: set[str] | None = None
        self.hits: list[EvidenceHit] = []

    def record_fact(self, fact: Any) -> None:
        self.hits.append(
            EvidenceHit(sha256=fact.evidence.sha256, locator=fact.locator, fact_key=fact.key)
        )

    def hosts(self) -> list[Host]:
        if self._hosts is None:
            self._hosts = list(self.session.scalars(select(Host)))
        return self._hosts

    def evidence_parsers(self) -> set[str]:
        if self._parsers is None:
            self._parsers = {
                name for (name,) in self.session.execute(select(Evidence.parser_name)) if name
            }
        return self._parsers

    @staticmethod
    def open_ports(host: Host) -> set[int]:
        return {s.port for s in host.services if s.state == "open"}


# --- host predicates ---------------------------------------------------------


@predicate("host.has_open_port", int)
def _host_has_open_port(ctx: MatchContext, host: Host, port: int) -> bool:
    return port in ctx.open_ports(host)


@predicate("host.lacks_open_port", int)
def _host_lacks_open_port(ctx: MatchContext, host: Host, port: int) -> bool:
    return port not in ctx.open_ports(host)


@predicate("host.has_fact", str)
def _host_has_fact(ctx: MatchContext, host: Host, key: str) -> bool:
    facts = current_facts(ctx.session, EntityType.HOST, host.id)
    if key in facts:
        ctx.record_fact(facts[key])
        return True
    return False


@predicate("host.lacks_fact", str)
def _host_lacks_fact(ctx: MatchContext, host: Host, key: str) -> bool:
    return key not in current_facts(ctx.session, EntityType.HOST, host.id)


@predicate("host.fact_equals", KeyValue)
def _host_fact_equals(ctx: MatchContext, host: Host, arg: KeyValue) -> bool:
    facts = current_facts(ctx.session, EntityType.HOST, host.id)
    if arg.key in facts and facts[arg.key].value == arg.value:
        ctx.record_fact(facts[arg.key])
        return True
    return False


# --- service predicates ------------------------------------------------------


@predicate("service.name_in", list[str])
def _service_name_in(ctx: MatchContext, service: Service, names: list[str]) -> bool:
    return (service.name or "").lower() in {n.lower() for n in names}


@predicate("service.port_in", list[int])
def _service_port_in(ctx: MatchContext, service: Service, ports: list[int]) -> bool:
    return service.port in set(ports)


# --- engagement predicates ---------------------------------------------------


@predicate("engagement.has_domain", None)
def _engagement_has_domain(ctx: MatchContext, _engagement: Any, _arg: None) -> bool:
    return ctx.session.scalar(select(Domain.id).limit(1)) is not None


@predicate("engagement.has_host_with_open_ports", list[int])
def _engagement_dc(ctx: MatchContext, _engagement: Any, ports: list[int]) -> bool:
    needed = set(ports)
    return any(needed <= ctx.open_ports(host) for host in ctx.hosts())


@predicate("engagement.lacks_evidence_from", str)
def _engagement_lacks_evidence(ctx: MatchContext, _engagement: Any, parser_name: str) -> bool:
    return parser_name not in ctx.evidence_parsers()


@predicate("engagement.lacks_fact_anywhere", str)
def _engagement_lacks_fact(ctx: MatchContext, _engagement: Any, key: str) -> bool:
    from vektore.storage.models import Fact

    return ctx.session.scalar(select(Fact.id).where(Fact.key == key).limit(1)) is None


@predicate("engagement.lacks_attempt", TechniqueMatch)
def _engagement_lacks_attempt(ctx: MatchContext, _engagement: Any, arg: TechniqueMatch) -> bool:
    needle = arg.technique_contains.lower()
    rows = ctx.session.execute(select(Attempt.technique))
    return not any(needle in (t or "").lower() for (t,) in rows)


# --- credential predicates ---------------------------------------------------


@predicate("credential.has_secret", None)
def _credential_has_secret(ctx: MatchContext, cred: Credential, _arg: None) -> bool:
    return bool(cred.secret)


@predicate("credential.untested_against_open_port", int)
def _credential_untested(ctx: MatchContext, cred: Credential, port: int) -> bool:
    targets = [h for h in ctx.hosts() if port in ctx.open_ports(h)]
    validated = {v.host_id for v in cred.validations}
    attempted = {
        host_id
        for (host_id,) in ctx.session.execute(
            select(Attempt.host_id).where(Attempt.credential_id == cred.id)
        )
        if host_id is not None
    }
    return any(h.id not in validated and h.id not in attempted for h in targets)


# --- principal predicates ----------------------------------------------------
# A principal is a login identity (username, domain) seen in the attempt ledger,
# whether or not a directory account exists for it.


@dataclass(frozen=True)
class Principal:
    name: str
    domain_name: str | None


@predicate("principal.failed_logins_within", Window)
def _principal_lockout(ctx: MatchContext, principal: Principal, window: Window) -> bool:
    times: list[datetime] = []
    rows = ctx.session.execute(
        select(Attempt.timestamp).where(
            Attempt.result == AttemptResult.FAIL,
            Attempt.username == principal.name,
            Attempt.domain_name.is_(principal.domain_name)
            if principal.domain_name is None
            else Attempt.domain_name == principal.domain_name,
        )
    )
    times = sorted(when for (when,) in rows)
    span = window.minutes * 60
    for i in range(len(times) - window.count + 1):
        if (times[i + window.count - 1] - times[i]).total_seconds() <= span:
            return True
    return False
