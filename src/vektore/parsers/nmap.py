"""nmap XML (-oX) parser.

Emits one HostRecord per host that nmap reports up, a ServiceRecord per explicitly
listed port with its state, and facts for addresses, OS detection, uptime, distance,
service details and every NSE script, keyed nse.<script_id>. Well-known scripts also
produce normalised facts (smb.signing_required, smb.os, ...).

Ignored on purpose: <hosthint>, <prescript>, <postscript>, <trace> hops and hosts whose
status is down. None of those are evidence that a host in scope exists.
"""

import re
import xml.etree.ElementTree as ET  # noqa: S405 - parsing is done through defusedxml below
from collections.abc import Iterator
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

from defusedxml import EntitiesForbidden, ExternalReferenceForbidden
from defusedxml.ElementTree import DefusedXMLParser
from defusedxml.ElementTree import parse as defused_parse

from vektore.parsers.base import (
    FactRecord,
    HostName,
    HostRecord,
    HostRef,
    Record,
    ServiceRecord,
    ServiceRef,
)

NAME = "nmap-xml"
KEY_CHARS = re.compile(r"[^a-z0-9_]")
NUL_SUFFIX = re.compile(r"(\\x00|\x00)+$")
HOSTNAME_KIND = {"user": "user", "PTR": "dns"}


class NmapXmlParser:
    name = NAME
    # The whole tree is held in memory until parsing moves to iterparse.
    max_bytes = 25 * 1024 * 1024

    def detect(self, filename: str, head: bytes) -> bool:
        return b"<nmaprun" in head

    def parse(self, path: Path) -> Iterator[Record]:
        root = _load(path)
        if root.tag != "nmaprun":
            raise ValueError(f"not an nmaprun document (root is <{root.tag}>)")
        run_start = _epoch(root.get("start"))
        for index, host in enumerate(root.findall("host"), start=1):
            yield from _host(host, f"/nmaprun/host[{index}]", run_start)


def _load(path: Path) -> ET.Element:
    parser = DefusedXMLParser(forbid_dtd=False, forbid_entities=True, forbid_external=True)

    def reject_external_doctype(name: str, sysid: str | None, pubid: str | None, _: int) -> None:
        if sysid or pubid:
            raise ExternalReferenceForbidden(None, None, sysid, pubid)

    parser.parser.StartDoctypeDeclHandler = reject_external_doctype
    try:
        return defused_parse(str(path), parser=parser).getroot()
    except EntitiesForbidden as exc:
        raise ValueError("XML entity declarations are not allowed in nmap output") from exc
    except ExternalReferenceForbidden as exc:
        raise ValueError("external DTD or entity references are not allowed") from exc
    except ET.ParseError as exc:
        raise ValueError(f"malformed XML: {exc}") from exc


def _epoch(value: str | None) -> datetime | None:
    if not value:
        return None
    try:
        return datetime.fromtimestamp(int(value), tz=UTC).replace(tzinfo=None)
    except (ValueError, OverflowError, OSError):
        return None


def _clean(value: str | None) -> str | None:
    if value is None:
        return None
    value = NUL_SUFFIX.sub("", value).strip()
    return value or None


def _host(host: ET.Element, loc: str, run_start: datetime | None) -> Iterator[Record]:
    status = host.find("status")
    if status is not None and status.get("state") != "up":
        return
    observed = _epoch(host.get("endtime")) or _epoch(host.get("starttime")) or run_start

    ip: str | None = None
    mac: tuple[str, str | None, str] | None = None
    for index, address in enumerate(host.findall("address"), start=1):
        kind = address.get("addrtype")
        if kind in ("ipv4", "ipv6") and ip is None:
            ip = address.get("addr")
        elif kind == "mac":
            mac = (address.get("addr", ""), address.get("vendor"), f"{loc}/address[{index}]")
    if ip is None:
        return

    names: list[HostName] = []
    for hostname in host.findall("hostnames/hostname"):
        name = _clean(hostname.get("name"))
        if name and all(n.name != name.lower() for n in names):
            kind = HOSTNAME_KIND.get(hostname.get("type", ""), "dns")
            names.append(HostName(name=name, kind=kind))  # type: ignore[arg-type]

    ref = HostRef(ip=ip)
    yield HostRecord(ip=ip, names=names, observed_at=observed, locator=loc)

    def fact(entity: Any, key: str, value: Any, locator: str) -> FactRecord:
        return FactRecord(
            entity=entity, key=key, value=value, observed_at=observed, locator=locator
        )

    if mac is not None and mac[0]:
        yield fact(ref, "net.mac", mac[0], mac[2])
        if mac[1]:
            yield fact(ref, "net.mac_vendor", mac[1], mac[2])

    for index, port in enumerate(host.findall("ports/port"), start=1):
        yield from _port(port, ref, f"{loc}/ports/port[{index}]", observed, fact)

    osmatch = host.find("os/osmatch")
    if osmatch is not None:
        os_loc = f"{loc}/os/osmatch[1]"
        if osmatch.get("name"):
            yield fact(ref, "os.name", osmatch.get("name"), os_loc)
        if osmatch.get("accuracy", "").isdigit():
            yield fact(ref, "os.accuracy", int(osmatch.get("accuracy", "0")), os_loc)
        osclass = osmatch.find("osclass")
        if osclass is not None and osclass.get("osfamily"):
            yield fact(ref, "os.family", osclass.get("osfamily"), os_loc)
        cpes = [c.text for c in osmatch.iter("cpe") if c.text]
        if cpes:
            yield fact(ref, "os.cpe", cpes, os_loc)

    uptime = host.find("uptime")
    if uptime is not None:
        if uptime.get("seconds", "").isdigit():
            yield fact(ref, "host.uptime_seconds", int(uptime.get("seconds", "0")), f"{loc}/uptime")
        if uptime.get("lastboot"):
            yield fact(ref, "host.lastboot", uptime.get("lastboot"), f"{loc}/uptime")

    distance = host.find("distance")
    if distance is not None and distance.get("value", "").isdigit():
        yield fact(ref, "host.distance", int(distance.get("value", "0")), f"{loc}/distance")

    for script in host.findall("hostscript/script"):
        script_id = script.get("id", "")
        script_loc = f"{loc}/hostscript/script[@id='{script_id}']"
        value = _script_value(script)
        if value not in (None, ""):
            yield fact(ref, _script_key(script_id), value, script_loc)
        yield from _well_known_host_script(script, script_id, ref, script_loc, fact)


def _port(
    port: ET.Element, ref: HostRef, loc: str, observed: datetime | None, fact: Any
) -> Iterator[Record]:
    state = port.find("state")
    try:
        portid = int(port.get("portid", ""))
    except ValueError:
        return
    proto = port.get("protocol", "tcp")
    if proto not in ("tcp", "udp", "sctp"):
        return
    service = port.find("service")
    get = service.get if service is not None else (lambda *_: None)
    yield ServiceRecord(
        host=ref,
        port=portid,
        proto=proto,  # type: ignore[arg-type]
        state=(state.get("state") if state is not None else None) or "unknown",
        name=_clean(get("name")),
        product=_clean(get("product")),
        version=_clean(get("version")),
        observed_at=observed,
        locator=loc,
    )
    svc_ref = ServiceRef(host=ref, port=portid, proto=proto)  # type: ignore[arg-type]
    if service is not None:
        svc_loc = f"{loc}/service"
        for attr, key in (
            ("extrainfo", "service.extrainfo"),
            ("tunnel", "service.tunnel"),
            ("hostname", "service.hostname"),
            ("ostype", "service.ostype"),
            ("devicetype", "service.devicetype"),
        ):
            value = _clean(service.get(attr))
            if value:
                yield fact(svc_ref, key, value, svc_loc)
        cpes = [c.text for c in service.findall("cpe") if c.text]
        if cpes:
            yield fact(svc_ref, "service.cpe", cpes, svc_loc)
    for script in port.findall("script"):
        script_id = script.get("id", "")
        value = _script_value(script)
        if value not in (None, ""):
            yield fact(svc_ref, _script_key(script_id), value, f"{loc}/script[@id='{script_id}']")


def _well_known_host_script(
    script: ET.Element, script_id: str, ref: HostRef, loc: str, fact: Any
) -> Iterator[Record]:
    elems = {e.get("key"): _clean(e.text) for e in script.findall("elem") if e.get("key")}
    if script_id == "smb-security-mode" and elems.get("message_signing"):
        # nmap reports "disabled", "supported" or "required". Only "required" stops an
        # NTLM relay; "supported but not required" is still relayable, so it maps to False.
        mode = elems["message_signing"].split()[0].lower()
        yield fact(ref, "smb.signing_mode", mode, loc)
        yield fact(ref, "smb.signing_required", mode == "required", loc)
    elif script_id == "smb-os-discovery":
        for key, fact_key in (
            ("os", "smb.os"),
            ("server", "smb.computer_name"),
            ("domain", "smb.domain"),
            ("fqdn", "smb.fqdn"),
            ("workgroup", "smb.workgroup"),
            ("cpe", "smb.os_cpe"),
        ):
            if elems.get(key):
                yield fact(ref, fact_key, elems[key], loc)


def _script_key(script_id: str) -> str:
    return "nse." + (KEY_CHARS.sub("_", script_id.lower()) or "unknown")


def _script_value(script: ET.Element) -> Any:
    if any(child.tag in ("elem", "table") for child in script):
        return _structure(script)
    return (script.get("output") or script.text or "").strip()


def _structure(element: ET.Element) -> Any:
    children = [c for c in element if c.tag in ("elem", "table")]
    if any(c.get("key") for c in children):
        return {(c.get("key") or str(i)): _leaf(c) for i, c in enumerate(children)}
    return [_leaf(c) for c in children]


def _leaf(element: ET.Element) -> Any:
    if element.tag == "table":
        return _structure(element)
    return (element.text or "").strip()
