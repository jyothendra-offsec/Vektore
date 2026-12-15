"""BloodHound Community Edition parser.

Reads a BloodHound CE collection zip (SharpHound CE or bloodhound-python CE) and yields
records. The zip is read with the bounded reader in ``services.archives``; members are
addressed by index and never extracted to disk. A zip whose members are themselves zips
(one per domain, as some sample sets ship) is flattened.

Each JSON member carries a ``meta`` block with a ``type`` and a ``version``. Legacy,
pre-CE exports have no ``meta`` block and are rejected with a clear error.

Mappings:
  computers      -> host records (+ OS, domain, is-DC, delegation, LAPS, DC registry facts)
  users          -> account records (+ sensitive-flag facts: AS-REP, delegation, SPN, ...)
  domains        -> domain records (+ functional level and trust facts)
  groups         -> admin-tier facts on the domain, from well-known SIDs
  gpos           -> GPO facts on the domain
  certtemplates  -> certificate-template facts (+ an ESC1 heuristic)
  enterprisecas  -> enterprise-CA facts on the domain

Groups are surfaced as facts rather than their own entity because the model has no group
entity; the facts carry the group name, its admin tier and its member count.
"""

import json
import re
from collections.abc import Iterator
from pathlib import Path

from vektore.parsers.base import (
    AccountRecord,
    AccountRef,
    DomainRecord,
    DomainRef,
    FactRecord,
    HostName,
    HostRecord,
    HostRef,
    Record,
)
from vektore.services.archives import ZipLimits, read_zip_members

_MB = 1024 * 1024
LIMITS = ZipLimits(max_members=5000, max_member_bytes=256 * _MB, max_total_bytes=512 * _MB)

# Process domains before anything that attaches a fact to a domain.
_TYPE_ORDER = {
    "domains": 0,
    "computers": 1,
    "users": 2,
    "groups": 3,
    "gpos": 4,
    "certtemplates": 5,
    "enterprisecas": 6,
}

# Well-known RID suffixes and built-in SIDs that mark an administrative tier.
_ADMIN_RIDS = {
    "-512": "Domain Admins",
    "-519": "Enterprise Admins",
    "-518": "Schema Admins",
    "-516": "Domain Controllers",
    "-498": "Enterprise Read-only Domain Controllers",
}
_ADMIN_BUILTINS = {
    "S-1-5-32-544": "Administrators",
    "S-1-5-32-548": "Account Operators",
    "S-1-5-32-549": "Server Operators",
    "S-1-5-32-550": "Print Operators",
    "S-1-5-32-551": "Backup Operators",
}

_CAMEL = re.compile(r"(?<!^)(?=[A-Z])")


def _snake(name: str) -> str:
    return _CAMEL.sub("_", name).lower()


class BloodHoundParser:
    name = "bloodhound-ce"
    max_bytes = 50 * _MB

    def detect(self, filename: str, head: bytes) -> bool:
        return head[:4] == b"PK\x03\x04" and filename.lower().endswith(".zip")

    def parse(self, path: Path) -> Iterator[Record]:
        docs = list(self._iter_docs(path.read_bytes(), depth=0))
        typed = [
            (name, doc)
            for name, doc in docs
            if isinstance(doc.get("meta"), dict) and doc["meta"].get("type")
        ]
        if not typed:
            raise ValueError(
                "no BloodHound Community Edition data found: no JSON member has a meta "
                "block. Legacy (pre-CE) exports are not supported; re-collect with "
                "SharpHound CE or bloodhound-python for CE."
            )
        typed.sort(key=lambda nd: _TYPE_ORDER.get(nd[1]["meta"]["type"], 99))
        for name, doc in typed:
            handler = _HANDLERS.get(doc["meta"]["type"])
            if handler is not None:
                yield from handler(doc.get("data") or [], name)

    def _iter_docs(self, raw: bytes, depth: int) -> Iterator[tuple[str, dict]]:
        for member in read_zip_members(raw, LIMITS):
            low = member.name.lower()
            if low.endswith(".json"):
                try:
                    doc = json.loads(member.data)
                except (json.JSONDecodeError, UnicodeDecodeError):
                    continue
                if isinstance(doc, dict):
                    yield member.name, doc
            elif low.endswith(".zip") and depth < 3:
                yield from self._iter_docs(member.data, depth + 1)


def _fact(entity: object, key: str, value: object, loc: str) -> FactRecord:
    return FactRecord(entity=entity, key=key, value=value, locator=loc)


def _computers(data: list, source: str) -> Iterator[Record]:
    for i, e in enumerate(data):
        p = e.get("Properties") or {}
        name = p.get("name") or p.get("samaccountname")
        if not name:
            continue
        ip = p.get("ipaddress") or None
        loc = f"{source}#computers[{i}]"
        yield HostRecord(ip=ip, names=[HostName(name=name, kind="fqdn")], locator=loc)
        ref = HostRef(ip=ip) if ip else HostRef(name=name)
        if p.get("domain"):
            yield _fact(ref, "ad.domain", p["domain"], loc)
        if p.get("operatingsystem"):
            yield _fact(ref, "ad.operating_system", p["operatingsystem"], loc)
        is_dc = e.get("IsDC")
        if is_dc is None:
            is_dc = p.get("isdc")
        if is_dc is None and str(e.get("PrimaryGroupSID") or "").endswith("-516"):
            # bloodhound-python does not set IsDC; the Domain Controllers primary group
            # (RID 516) identifies a DC.
            is_dc = True
        if is_dc is not None:
            yield _fact(ref, "ad.is_dc", bool(is_dc), loc)
        if p.get("enabled") is not None:
            yield _fact(ref, "ad.enabled", bool(p["enabled"]), loc)
        if p.get("unconstraineddelegation"):
            yield _fact(ref, "ad.computer.unconstrained_delegation", True, loc)
        if p.get("trustedtoauth"):
            yield _fact(ref, "ad.computer.trusted_to_auth", True, loc)
        if p.get("haslaps") is not None:
            yield _fact(ref, "ad.computer.has_laps", bool(p["haslaps"]), loc)
        reg = e.get("DCRegistryData")
        if isinstance(reg, dict):
            for k, v in reg.items():
                if v is not None:
                    yield _fact(ref, f"ad.dc.{_snake(k)}", v, loc)


_USER_FLAGS = {
    "dontreqpreauth": "ad.user.dontreqpreauth",
    "unconstraineddelegation": "ad.user.unconstrained_delegation",
    "trustedtoauth": "ad.user.trusted_to_auth",
    "pwdneverexpires": "ad.user.pwd_never_expires",
    "sensitive": "ad.user.sensitive",
    "hasspn": "ad.user.has_spn",
    "passwordnotreqd": "ad.user.password_not_required",
}


def _users(data: list, source: str) -> Iterator[Record]:
    for i, e in enumerate(data):
        p = e.get("Properties") or {}
        sam = p.get("samaccountname")
        if not sam:
            continue
        domain = p.get("domain")
        loc = f"{source}#users[{i}]"
        yield AccountRecord(
            domain=domain, name=sam, kind="user", sid=e.get("ObjectIdentifier"), locator=loc
        )
        ref = AccountRef(domain=domain, name=sam, account_kind="user")
        if p.get("enabled") is not None:
            yield _fact(ref, "ad.user.enabled", bool(p["enabled"]), loc)
        if p.get("admincount"):
            yield _fact(ref, "ad.user.admincount", True, loc)
        for prop, key in _USER_FLAGS.items():
            if p.get(prop):
                yield _fact(ref, key, True, loc)


def _domains(data: list, source: str) -> Iterator[Record]:
    for i, e in enumerate(data):
        p = e.get("Properties") or {}
        name = p.get("name") or p.get("domain")
        if not name:
            continue
        loc = f"{source}#domains[{i}]"
        yield DomainRecord(name=name, sid=e.get("ObjectIdentifier"), locator=loc)
        ref = DomainRef(name=name)
        if p.get("functionallevel"):
            yield _fact(ref, "ad.functional_level", p["functionallevel"], loc)
        for trust in e.get("Trusts") or []:
            yield _fact(
                ref,
                "ad.trust",
                {
                    "target": trust.get("TargetDomainName"),
                    "direction": trust.get("TrustDirection"),
                    "type": trust.get("TrustType"),
                    "transitive": trust.get("IsTransitive"),
                    "sid_filtering": trust.get("SidFilteringEnabled"),
                },
                loc,
            )


def _admin_tier(oid: str) -> str | None:
    if oid in _ADMIN_BUILTINS:
        return _ADMIN_BUILTINS[oid]
    for suffix, tier in _ADMIN_RIDS.items():
        if oid.endswith(suffix):
            return tier
    return None


def _groups(data: list, source: str) -> Iterator[Record]:
    for i, e in enumerate(data):
        p = e.get("Properties") or {}
        domain = p.get("domain")
        if not domain:
            continue
        tier = _admin_tier(e.get("ObjectIdentifier") or "")
        if tier is None:
            continue
        members = e.get("Members") or []
        yield _fact(
            DomainRef(name=domain),
            "ad.admin_group",
            {"name": p.get("name"), "tier": tier, "members": len(members)},
            f"{source}#groups[{i}]",
        )


def _gpos(data: list, source: str) -> Iterator[Record]:
    for i, e in enumerate(data):
        p = e.get("Properties") or {}
        domain = p.get("domain")
        if not domain:
            continue
        yield _fact(
            DomainRef(name=domain),
            "ad.gpo",
            {"name": p.get("name"), "gpcpath": p.get("gpcpath")},
            f"{source}#gpos[{i}]",
        )


def _certtemplates(data: list, source: str) -> Iterator[Record]:
    for i, e in enumerate(data):
        p = e.get("Properties") or {}
        domain = p.get("domain")
        if not domain:
            continue
        ref = DomainRef(name=domain)
        loc = f"{source}#certtemplates[{i}]"
        yield _fact(ref, "ad.cert_template", {"name": p.get("name")}, loc)
        # ESC1: enrollee supplies subject, client-auth enabled, no manager approval and
        # no authorized signatures required.
        if (
            p.get("enrolleesuppliessubject")
            and p.get("authenticationenabled")
            and not p.get("requiresmanagerapproval")
            and not p.get("authorizedsignatures")
        ):
            yield _fact(ref, "ad.esc1", {"template": p.get("name")}, loc)


def _enterprisecas(data: list, source: str) -> Iterator[Record]:
    for i, e in enumerate(data):
        p = e.get("Properties") or {}
        domain = p.get("domain")
        if not domain:
            continue
        yield _fact(
            DomainRef(name=domain),
            "ad.enterprise_ca",
            {
                "name": p.get("caname") or p.get("name"),
                "dnshostname": p.get("dnshostname"),
                "flags": p.get("flags"),
            },
            f"{source}#enterprisecas[{i}]",
        )


# archives raises ArchiveLimitError (a ValueError subclass) for a corrupt or oversized zip,
# so parse() surfaces one ValueError type for all malformed input.
_HANDLERS = {
    "computers": _computers,
    "users": _users,
    "domains": _domains,
    "groups": _groups,
    "gpos": _gpos,
    "certtemplates": _certtemplates,
    "enterprisecas": _enterprisecas,
}
