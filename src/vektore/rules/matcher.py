"""Evaluate rules against one engagement and produce findings."""

import shlex
import string
from collections.abc import Iterator
from dataclasses import dataclass, field

from sqlalchemy import select
from sqlalchemy.orm import Session

from vektore.rules.predicates import PREDICATES, EvidenceHit, MatchContext, Principal
from vektore.rules.schema import Rule
from vektore.storage.models import Attempt, Credential, Domain, Host, Service

SEVERITY_ORDER = {"high": 0, "medium": 1, "low": 2, "info": 3}


@dataclass
class EvidenceRef:
    sha256: str
    locator: str | None
    fact_key: str


@dataclass
class Finding:
    rule_id: str
    title: str
    scope: str
    kind: str
    severity: str
    entity_type: str
    entity_id: int | None
    entity_label: str
    advice: str
    command: str | None
    command_note: str | None = None
    evidence: list[EvidenceRef] = field(default_factory=list)
    tags: list[str] = field(default_factory=list)
    references: list[str] = field(default_factory=list)

    @property
    def key(self) -> str:
        ref = str(self.entity_id) if self.entity_id is not None else self.entity_label
        return f"{self.rule_id}:{self.entity_type}:{ref}"


class _SafeDict(dict):
    def __missing__(self, key: str) -> str:
        return "{" + key + "}"


def _has_control_chars(text: str) -> bool:
    return any(ord(ch) < 32 or ord(ch) == 127 for ch in text)


def _render_command(template: str, context: dict) -> tuple[str | None, str | None]:
    """Render a command template, shell-quoting every substituted value.

    A value with control characters or newlines is never quoted into a command: the
    command is omitted and a note explains why. Secrets are never in the context, so a
    rendered command cannot contain one; rules write <password> literally instead.
    """
    used = {name for _, name, _, _ in string.Formatter().parse(template) if name}
    quoted: dict[str, str] = {}
    for key in used:
        value = context.get(key)
        if value is None:
            continue
        text = str(value)
        if _has_control_chars(text):
            return None, f"command omitted: the value for {{{key}}} contains control characters"
        quoted[key] = shlex.quote(text)
    return template.format_map(_SafeDict(quoted)), None


def evaluate(session: Session, rules: list[Rule]) -> list[Finding]:
    ctx = MatchContext(session)
    findings: list[Finding] = []
    for rule in rules:
        for entity in _entities(session, rule.scope):
            ctx.hits = []
            if all(_run(ctx, entry, entity) for entry in rule.when):
                findings.append(_finding(rule, entity, ctx.hits))
    findings.sort(key=lambda f: (SEVERITY_ORDER.get(f.severity, 9), f.rule_id, f.entity_label))
    return findings


def coverage_progress(session: Session, rules: list[Rule]) -> tuple[int, int]:
    """Return (checked, total) applicable coverage checks.

    A coverage rule applied to an applicable entity is a check; the check is still *open*
    when the rule fires (the gap exists) and *checked* when it does not. Weakness rules are
    not coverage, so they are ignored here.
    """
    ctx = MatchContext(session)
    total = 0
    open_ = 0
    for rule in rules:
        if rule.kind != "coverage":
            continue
        for entity in _entities(session, rule.scope):
            total += 1
            ctx.hits = []
            if all(_run(ctx, entry, entity) for entry in rule.when):
                open_ += 1
    return total - open_, total


def _run(ctx: MatchContext, entry: dict, entity: object) -> bool:
    (name, raw) = next(iter(entry.items()))
    predicate = PREDICATES[name]
    arg = predicate.adapter.validate_python(raw)
    return predicate.func(ctx, entity, arg)


def _entities(session: Session, scope: str) -> Iterator[object]:
    if scope == "engagement":
        yield object()
        return
    if scope == "principal":
        seen: set[tuple[str, str | None]] = set()
        rows = session.execute(
            select(Attempt.username, Attempt.domain_name).where(Attempt.username.is_not(None))
        )
        for username, domain_name in rows:
            key = (username, domain_name)
            if key not in seen:
                seen.add(key)
                yield Principal(name=username, domain_name=domain_name)
        return
    model = {
        "host": Host,
        "service": Service,
        "credential": Credential,
        "domain": Domain,
    }[scope]
    yield from session.scalars(select(model))


def _finding(rule: Rule, entity: object, hits: list[EvidenceHit]) -> Finding:
    entity_id, label, context = _identify(rule.scope, entity)
    command, note = _render_command(rule.command, context) if rule.command else (None, None)
    evidence = [EvidenceRef(sha256=h.sha256, locator=h.locator, fact_key=h.fact_key) for h in hits]
    return Finding(
        rule_id=rule.id,
        title=rule.title,
        scope=rule.scope,
        kind=rule.kind,
        severity=rule.severity,
        entity_type=rule.scope,
        entity_id=entity_id,
        entity_label=label,
        advice=rule.advice.format_map(_SafeDict(context)),
        command=command,
        command_note=note,
        evidence=evidence,
        tags=list(rule.tags),
        references=list(rule.references),
    )


def _identify(scope: str, entity: object) -> tuple[int | None, str, dict]:
    if scope == "engagement":
        return None, "engagement", {"engagement": "engagement"}
    if isinstance(entity, Host):
        label = entity.ip or (entity.aliases[0].name if entity.aliases else f"host-{entity.id}")
        name = entity.aliases[0].name if entity.aliases else label
        return entity.id, label, {"host": label, "name": name}
    if isinstance(entity, Service):
        label = f"{entity.host.ip or entity.host_id}:{entity.port}/{entity.proto}"
        return (
            entity.id,
            label,
            {
                "host": entity.host.ip or "",
                "port": entity.port,
                "proto": entity.proto,
                "service": entity.name or "",
            },
        )
    if isinstance(entity, Credential):
        label = f"{entity.username}@{entity.domain_name}" if entity.domain_name else entity.username
        return (
            entity.id,
            label,
            {"cred": label, "user": entity.username, "domain": entity.domain_name or ""},
        )
    if isinstance(entity, Principal):
        domain = entity.domain_name or ""
        label = f"{entity.name}@{domain}" if domain else entity.name
        return None, label, {"principal": label, "name": entity.name, "domain": domain}
    if isinstance(entity, Domain):
        return entity.id, entity.name, {"domain": entity.name}
    return None, str(entity), {}
