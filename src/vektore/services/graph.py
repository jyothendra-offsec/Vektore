"""Build the engagement graph in Cytoscape.js element format, plus per-node detail.

Everything here is derived from rows that already exist (hosts, services, domains,
accounts, credentials, validations, facts, CVE candidates). No new relationships are
invented: an edge is drawn only where a real foreign key or fact backs it.
"""

from typing import Any

from sqlalchemy import select
from sqlalchemy.orm import Session

from vektore.services.masking import mask_secret
from vektore.storage.models import (
    Account,
    Attempt,
    AttemptResult,
    Credential,
    CredentialValidation,
    CveCandidate,
    Domain,
    EntityType,
    Host,
    Quarantine,
    QuarantineStatus,
    Service,
)
from vektore.storage.queries import current_facts

_DOMAIN_FACT_KEYS = ("ad.domain", "smb.domain")


def _host_label(host: Host) -> str:
    if host.ip:
        return host.ip
    return host.aliases[0].name if host.aliases else f"host {host.id}"


def _service_label(service: Service) -> str:
    return f"{service.port}/{service.proto}" + (f" {service.name}" if service.name else "")


def _fact_values(facts: dict) -> dict[str, Any]:
    return {key: fact.value for key, fact in facts.items()}


def build_graph(session: Session) -> dict[str, list[dict]]:
    """Return {"nodes": [...], "edges": [...]} in Cytoscape element format."""
    nodes: list[dict] = []
    edges: list[dict] = []

    hosts = list(session.scalars(select(Host)))
    host_facts = {h.id: current_facts(session, EntityType.HOST, h.id) for h in hosts}

    cve_host_ids = {hid for (hid,) in session.execute(select(CveCandidate.host_id)) if hid}
    cve_service_ids = {sid for (sid,) in session.execute(select(CveCandidate.service_id)) if sid}
    cred_host_ids = {hid for (hid,) in session.execute(select(CredentialValidation.host_id)) if hid}

    domains = list(session.scalars(select(Domain)))
    domain_id_by_name: dict[str, int] = {}
    for d in domains:
        domain_id_by_name[d.name.lower()] = d.id
        if d.netbios:
            domain_id_by_name[d.netbios.lower()] = d.id

    for h in hosts:
        facts = host_facts[h.id]
        nodes.append(
            {
                "data": {
                    "id": f"host:{h.id}",
                    "label": _host_label(h),
                    "kind": "host",
                    "scope": "in",
                    "is_dc": _flag(facts, "ad.is_dc"),
                    "admin": _flag(facts, "smb.admin_access"),
                    "has_cve": h.id in cve_host_ids,
                    "has_cred": h.id in cred_host_ids,
                }
            }
        )

    for d in domains:
        nodes.append({"data": {"id": f"domain:{d.id}", "label": d.name, "kind": "domain"}})

    for s in session.scalars(select(Service)):
        nodes.append(
            {
                "data": {
                    "id": f"svc:{s.id}",
                    "label": _service_label(s),
                    "kind": "service",
                    "has_cve": s.id in cve_service_ids,
                }
            }
        )
        edges.append(
            {
                "data": {
                    "id": f"runs:{s.id}",
                    "source": f"svc:{s.id}",
                    "target": f"host:{s.host_id}",
                    "rel": "runs-on",
                }
            }
        )

    # Host belongs-to domain, drawn from an ad.domain / smb.domain fact that names a domain.
    for h in hosts:
        for key in _DOMAIN_FACT_KEYS:
            fact = host_facts[h.id].get(key)
            if fact and isinstance(fact.value, str):
                did = domain_id_by_name.get(fact.value.lower())
                if did is not None:
                    edges.append(
                        {
                            "data": {
                                "id": f"hd:{h.id}",
                                "source": f"host:{h.id}",
                                "target": f"domain:{did}",
                                "rel": "belongs-to",
                            }
                        }
                    )
                    break

    for a in session.scalars(select(Account)):
        nodes.append(
            {
                "data": {
                    "id": f"acct:{a.id}",
                    "label": a.name,
                    "kind": "account",
                    "account_kind": a.kind.value,
                }
            }
        )
        if a.domain_id:
            edges.append(
                {
                    "data": {
                        "id": f"ad:{a.id}",
                        "source": f"acct:{a.id}",
                        "target": f"domain:{a.domain_id}",
                        "rel": "belongs-to",
                    }
                }
            )
        if a.host_id:
            edges.append(
                {
                    "data": {
                        "id": f"ah:{a.id}",
                        "source": f"acct:{a.id}",
                        "target": f"host:{a.host_id}",
                        "rel": "on-host",
                    }
                }
            )

    failed = {
        (a.username, a.domain_name)
        for a in session.scalars(select(Attempt).where(Attempt.result == AttemptResult.FAIL))
    }
    for c in session.scalars(select(Credential)):
        validations = c.validations
        if validations:
            status = "validated"
        elif (c.username, c.domain_name) in failed:
            status = "failed"
        else:
            status = "unknown"
        label = f"{c.username}@{c.domain_name}" if c.domain_name else c.username
        nodes.append(
            {
                "data": {
                    "id": f"cred:{c.id}",
                    "label": label,
                    "kind": "credential",
                    "status": status,
                    "secret_type": c.secret_type.value,
                }
            }
        )
        if c.account_id:
            edges.append(
                {
                    "data": {
                        "id": f"ca:{c.id}",
                        "source": f"cred:{c.id}",
                        "target": f"acct:{c.account_id}",
                        "rel": "has-credential",
                    }
                }
            )
        for v in validations:
            edges.append(
                {
                    "data": {
                        "id": f"cv:{c.id}:{v.host_id}",
                        "source": f"cred:{c.id}",
                        "target": f"host:{v.host_id}",
                        "rel": "valid-on",
                        "admin": _flag(host_facts.get(v.host_id, {}), "smb.admin_access"),
                    }
                }
            )

    pending_hosts = session.scalars(
        select(Quarantine).where(
            Quarantine.status == QuarantineStatus.PENDING,
            Quarantine.entity_type == EntityType.HOST,
        )
    )
    for q in pending_hosts:
        payload = q.payload or {}
        names = payload.get("names") or []
        first_name = names[0].get("name") if names else None
        label = payload.get("ip") or first_name or f"quarantine {q.id}"
        nodes.append(
            {
                "data": {
                    "id": f"quar:{q.id}",
                    "label": label,
                    "kind": "quarantine",
                    "scope": "quarantine",
                }
            }
        )

    return {"nodes": nodes, "edges": edges}


def _flag(facts: dict, key: str) -> bool:
    fact = facts.get(key)
    return bool(fact and fact.value)


def entity_detail(session: Session, kind: str, entity_id: int) -> dict[str, Any] | None:
    """Facts and related items for one node, for the graph sidebar."""
    if kind == "host":
        host = session.get(Host, entity_id)
        if host is None:
            return None
        services = [f"{s.port}/{s.proto}" + (f" {s.name}" if s.name else "") for s in host.services]
        creds = session.scalars(
            select(Credential)
            .join(Credential.validations)
            .where(Credential.validations.any(host_id=host.id))
        )
        cves = session.scalars(select(CveCandidate).where(CveCandidate.host_id == host.id))
        return {
            "kind": "host",
            "label": _host_label(host),
            "facts": _fact_values(current_facts(session, EntityType.HOST, host.id)),
            "services": services,
            "credentials": sorted({_cred_label(c) for c in creds}),
            "cve_candidates": [c.cve_id for c in cves],
        }
    if kind == "svc":
        service = session.get(Service, entity_id)
        if service is None:
            return None
        cves = session.scalars(select(CveCandidate).where(CveCandidate.service_id == service.id))
        return {
            "kind": "service",
            "label": _service_label(service),
            "facts": _fact_values(current_facts(session, EntityType.SERVICE, service.id)),
            "host": service.host.ip if service.host else None,
            "cve_candidates": [c.cve_id for c in cves],
        }
    if kind == "domain":
        domain = session.get(Domain, entity_id)
        if domain is None:
            return None
        return {
            "kind": "domain",
            "label": domain.name,
            "facts": _fact_values(current_facts(session, EntityType.DOMAIN, domain.id)),
            "accounts": sorted(a.name for a in domain.accounts),
        }
    if kind == "acct":
        account = session.get(Account, entity_id)
        if account is None:
            return None
        creds = session.scalars(select(Credential).where(Credential.account_id == account.id))
        return {
            "kind": "account",
            "label": account.name,
            "account_kind": account.kind.value,
            "facts": _fact_values(current_facts(session, EntityType.ACCOUNT, account.id)),
            "credentials": sorted(_cred_label(c) for c in creds),
        }
    if kind == "cred":
        cred = session.get(Credential, entity_id)
        if cred is None:
            return None
        return {
            "kind": "credential",
            "label": _cred_label(cred),
            "secret_type": cred.secret_type.value,
            "secret_masked": mask_secret(cred.secret),
            "validated_on": sorted(v.host.ip or "?" for v in cred.validations),
        }
    return None


def _cred_label(cred: Credential) -> str:
    return f"{cred.username}@{cred.domain_name}" if cred.domain_name else cred.username
