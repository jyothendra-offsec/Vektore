"""Decide whether an address or name falls inside the engagement scope."""

import ipaddress
from collections.abc import Iterable

from vektore.parsers.base import normalize_name
from vektore.storage.registry import ScopeItem

Network = ipaddress.IPv4Network | ipaddress.IPv6Network


class ScopeMatcher:
    """CIDR entries constrain IPs, domain entries constrain names.

    A dimension with no entries is unconstrained: a scope of CIDRs only does not
    quarantine directory objects, and an empty scope allows everything.

    A domain entry matches by default only that exact name: ``corp.example`` matches
    ``corp.example`` and nothing else. To include subdomains the operator types a
    wildcard, ``*.corp.example``, which matches the apex and any name under it. This
    keeps admitting a domain from silently widening scope to its whole subtree.
    """

    def __init__(self, items: Iterable[ScopeItem]) -> None:
        self.networks: list[Network] = []
        self.domains: list[str] = []
        for item in items:
            if item.kind == "cidr":
                self.networks.append(ipaddress.ip_network(item.value, strict=False))
            elif item.kind == "domain":
                self.domains.append(normalize_name(item.value))

    @property
    def is_empty(self) -> bool:
        return not self.networks and not self.domains

    def ip_in_scope(self, ip: str) -> bool:
        if not self.networks:
            return True
        try:
            address = ipaddress.ip_address(ip)
        except ValueError:
            return False
        return any(address in network for network in self.networks)

    def name_in_scope(self, name: str) -> bool:
        if not self.domains:
            return True
        name = normalize_name(name)
        for domain in self.domains:
            if domain.startswith("*."):
                base = domain[2:]
                if name == base or name.endswith("." + base):
                    return True
            elif name == domain:
                return True
        return False

    def host_in_scope(self, ip: str | None, names: Iterable[str]) -> bool:
        if ip:
            return self.ip_in_scope(ip)
        names = list(names)
        if names:
            return any(self.name_in_scope(n) for n in names)
        return False
