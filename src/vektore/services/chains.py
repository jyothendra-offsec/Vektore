"""Credential pivot-chain analysis.

A chain models lateral movement from the engagement's real links:

    credential A --(validates on)--> host B --(account located on B)--> credential C
      --(validates on)--> host D --> ...

Working credentials come from ``credential_validations``; the credentials obtained by
compromising a host come from accounts located on it (``account.host_id``) and their
``credential.account_id`` links. Each chain is the longest simple path (no host repeats)
from a starting credential. Chains are recomputed on every upload and stored whole.
"""

from collections import defaultdict
from dataclasses import dataclass, field

from sqlalchemy import select
from sqlalchemy.orm import Session

from vektore.storage.models import (
    Account,
    Chain,
    Credential,
    CredentialValidation,
    EntityType,
    Fact,
    Host,
)

_MAX_DEPTH = 20


@dataclass
class ChainResult:
    length: int
    reaches_dc: bool
    reaches_admin: bool
    path: list[dict] = field(default_factory=list)


def compute_chains(session: Session) -> list[ChainResult]:
    creds = {c.id: c for c in session.scalars(select(Credential))}
    host_ip = {h.id: h.ip for h in session.scalars(select(Host))}

    cred_hosts: dict[int, set[int]] = defaultdict(set)
    for v in session.scalars(select(CredentialValidation)):
        cred_hosts[v.credential_id].add(v.host_id)

    account_creds: dict[int, list[int]] = defaultdict(list)
    for c in creds.values():
        if c.account_id:
            account_creds[c.account_id].append(c.id)

    host_creds: dict[int, set[int]] = defaultdict(set)
    for a in session.scalars(select(Account).where(Account.host_id.isnot(None))):
        for cid in account_creds.get(a.id, []):
            host_creds[a.host_id].add(cid)

    dc_hosts = _fact_true_hosts(session, "ad.is_dc")
    admin_hosts = _fact_true_hosts(session, "smb.admin_access")

    def label(cred_id: int) -> str:
        c = creds[cred_id]
        return f"{c.username}@{c.domain_name}" if c.domain_name else c.username

    def step(cred_id: int, host_id: int) -> dict:
        return {
            "credential_id": cred_id,
            "credential": label(cred_id),
            "host_id": host_id,
            "host_ip": host_ip.get(host_id),
            "admin": host_id in admin_hosts,
            "is_dc": host_id in dc_hosts,
        }

    def extend(cred_id: int, visited: frozenset[int]) -> list[dict]:
        if len(visited) >= _MAX_DEPTH:
            return []
        best: list[dict] = []
        for host_id in sorted(cred_hosts.get(cred_id, ())):
            if host_id in visited:
                continue
            tail: list[dict] = []
            for next_cred in sorted(host_creds.get(host_id, ())):
                candidate = extend(next_cred, visited | {host_id})
                if len(candidate) > len(tail):
                    tail = candidate
            path = [step(cred_id, host_id), *tail]
            if len(path) > len(best):
                best = path
        return best

    results: list[ChainResult] = []
    seen: set[tuple] = set()
    for start in sorted(cred_hosts):
        path = extend(start, frozenset())
        if not path:
            continue
        key = (start, tuple(s["host_id"] for s in path))
        if key in seen:
            continue
        seen.add(key)
        results.append(
            ChainResult(
                length=len(path),
                reaches_dc=any(s["is_dc"] for s in path),
                reaches_admin=any(s["admin"] for s in path),
                path=path,
            )
        )
    results.sort(key=lambda c: (-c.length, not c.reaches_dc, not c.reaches_admin))
    return results


def _fact_true_hosts(session: Session, key: str) -> set[int]:
    return {
        f.entity_id
        for f in session.scalars(
            select(Fact).where(Fact.entity_type == EntityType.HOST, Fact.key == key)
        )
        if f.value
    }


def store_chains(session: Session, chains: list[ChainResult]) -> int:
    session.query(Chain).delete()
    session.flush()
    for c in chains:
        session.add(
            Chain(
                length=c.length,
                reaches_dc=c.reaches_dc,
                reaches_admin=c.reaches_admin,
                path=c.path,
            )
        )
    return len(chains)


def refresh_chains(session: Session) -> int:
    """Recompute and replace all chains. No external data needed, so it always runs."""
    return store_chains(session, compute_chains(session))
