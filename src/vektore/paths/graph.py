"""Build the weighted directed attack graph from the engagement's real links.

Nodes are states an attacker can hold:

* ``entry`` — the tester's starting position.
* ``host:<id>`` — code execution / access on a host.
* ``cred:<id>`` — possession of a credential.

Edges are actions, each with a cost (lower is easier) and a type:

* ``known_credential`` (entry -> cred, 0): the tester already holds captured credentials.
* ``validates_on`` (cred -> host, 1; 0.5 when the host grants admin): a credential that
  validates on a host, from ``credential_validations``.
* ``looted_from_host`` (host -> cred, 1): compromising a host yields credentials of accounts
  located on it, derived from ``account.host_id`` -> ``credential.account_id``.
* ``exploit_cve`` (entry -> host, or host -> host within the same /24, weight by CVE tier): a
  CVE candidate on the target host. The host -> host form requires same-subnet reachability,
  so network reachability gates exploitation rather than granting compromise on its own.

Credential reuse (one secret working on several hosts) and pivoting both emerge from
following cred and host nodes; no separate edge is invented for them.
"""

from __future__ import annotations

import ipaddress
from collections import defaultdict
from dataclasses import dataclass, field

from sqlalchemy import select
from sqlalchemy.orm import Session

from vektore.storage.models import (
    Account,
    Credential,
    CredentialValidation,
    CveCandidate,
    CveConfidence,
    EntityType,
    Fact,
    Host,
)

ENTRY = "entry"

W_KNOWN_CREDENTIAL = 0.0
W_VALIDATES = 1.0
W_VALIDATES_ADMIN = 0.5
W_LOOT = 1.0
CVE_WEIGHT: dict[str, float] = {"confirmed": 2.0, "medium": 5.0, "low": 10.0}


@dataclass
class Edge:
    src: str
    dst: str
    weight: float
    edge_type: str
    confidence: str | None = None


@dataclass
class AttackGraph:
    edges: list[Edge] = field(default_factory=list)
    labels: dict[str, str] = field(default_factory=dict)
    adjacency: dict[str, list[Edge]] = field(default_factory=lambda: defaultdict(list))
    dc_hosts: set[str] = field(default_factory=set)
    admin_hosts: set[str] = field(default_factory=set)
    cve_hosts: set[str] = field(default_factory=set)

    def add(self, edge: Edge) -> None:
        self.edges.append(edge)
        self.adjacency[edge.src].append(edge)


def _fact_true_hosts(session: Session, key: str) -> set[int]:
    return {
        f.entity_id
        for f in session.scalars(
            select(Fact).where(Fact.entity_type == EntityType.HOST, Fact.key == key)
        )
        if f.value
    }


def _subnet(ip: str | None) -> str | None:
    if not ip:
        return None
    try:
        return str(ipaddress.ip_network(f"{ip}/24", strict=False))
    except ValueError:
        return None


def build_attack_graph(session: Session) -> AttackGraph:
    graph = AttackGraph()

    hosts = {h.id: h for h in session.scalars(select(Host))}
    creds = {c.id: c for c in session.scalars(select(Credential))}
    graph.labels[ENTRY] = "Entry"
    for h in hosts.values():
        graph.labels[f"host:{h.id}"] = h.ip or f"host {h.id}"
    for c in creds.values():
        graph.labels[f"cred:{c.id}"] = (
            f"{c.username}@{c.domain_name}" if c.domain_name else c.username
        )

    dc = _fact_true_hosts(session, "ad.is_dc")
    admin = _fact_true_hosts(session, "smb.admin_access")
    graph.dc_hosts = {f"host:{hid}" for hid in dc if hid in hosts}
    graph.admin_hosts = {f"host:{hid}" for hid in admin if hid in hosts}

    # A credential located on a host (its account lives there) is obtained by compromising that
    # host, not held up front. Everything else is a credential the tester already captured.
    account_creds: dict[int, list[int]] = defaultdict(list)
    for c in creds.values():
        if c.account_id:
            account_creds[c.account_id].append(c.id)
    looted: set[int] = set()
    # host -> cred: compromising a host yields credentials of accounts located on it.
    for a in session.scalars(select(Account).where(Account.host_id.isnot(None))):
        for cid in account_creds.get(a.id, []):
            graph.add(Edge(f"host:{a.host_id}", f"cred:{cid}", W_LOOT, "looted_from_host"))
            looted.add(cid)

    # entry -> cred: the tester already holds every captured (not looted) credential.
    for cid in creds:
        if cid not in looted:
            graph.add(Edge(ENTRY, f"cred:{cid}", W_KNOWN_CREDENTIAL, "known_credential"))

    # cred -> host: a credential that validates on a host (cheaper when it grants admin).
    for v in session.scalars(select(CredentialValidation)):
        if v.credential_id not in creds or v.host_id not in hosts:
            continue
        weight = W_VALIDATES_ADMIN if v.host_id in admin else W_VALIDATES
        graph.add(Edge(f"cred:{v.credential_id}", f"host:{v.host_id}", weight, "validates_on"))

    # exploit_cve: a CVE candidate on a host. Best (cheapest) tier per host.
    best_tier: dict[int, tuple[float, str]] = {}
    for cand in session.scalars(select(CveCandidate).where(CveCandidate.host_id.isnot(None))):
        tier = (
            cand.confidence.value if isinstance(cand.confidence, CveConfidence) else cand.confidence
        )
        weight = CVE_WEIGHT.get(tier)
        if weight is None or cand.host_id not in hosts:
            continue
        if cand.host_id not in best_tier or weight < best_tier[cand.host_id][0]:
            best_tier[cand.host_id] = (weight, tier)
    graph.cve_hosts = {f"host:{hid}" for hid in best_tier}

    subnets = {hid: _subnet(h.ip) for hid, h in hosts.items()}
    for hid, (weight, tier) in best_tier.items():
        # Initial foothold: exploit an exposed host directly.
        graph.add(Edge(ENTRY, f"host:{hid}", weight, "exploit_cve", tier))
        # Pivot: exploit from any same-subnet host already held.
        for other, other_net in subnets.items():
            if other != hid and other_net is not None and other_net == subnets[hid]:
                graph.add(Edge(f"host:{other}", f"host:{hid}", weight, "exploit_cve", tier))

    return graph
