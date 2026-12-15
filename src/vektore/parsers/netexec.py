"""NetExec (nxc) text-log parser.

NetExec prints one line per host and action in a fixed columnar format::

    PROTO   IP            PORT   HOSTNAME   [status] message

where status is ``[*]`` (info), ``[+]`` (success) or ``[-]`` (failure). The same format is
used by every protocol (SMB, LDAP, WINRM, RDP, SSH, FTP, MSSQL, ...). Lines that are not in
this format (banners, blank lines) are skipped, not errored.

What it extracts:
  ``[*]`` info     -> host + facts (OS, domain, SMB signing, SMBv1)
  ``[+]`` success  -> credential record; ``(Pwn3d!)`` -> admin-access fact on the host
  ``[-]`` failure  -> attempt record (fail) carrying the attempted secret and status code
  share block      -> service facts (share name, permissions, remark)
  ``--users``      -> account records

The attempted secret on a failure is kept on the record only so the ingest layer can match
it, in memory, against a stored credential; it is never persisted for a failed attempt.
"""

import re
from collections.abc import Iterator
from pathlib import Path

from vektore.parsers.base import (
    AccountRecord,
    AttemptRecord,
    CredentialRecord,
    CredentialRef,
    FactRecord,
    HostName,
    HostRecord,
    HostRef,
    Record,
    ServiceRecord,
    ServiceRef,
)

_ANSI = re.compile(r"\x1b\[[0-9;]*[A-Za-z]")
_LINE = re.compile(
    r"^(?P<proto>[A-Z]{2,6})\s+(?P<ip>\S+)\s+(?P<port>\d{1,5})\s+(?P<host>\S+)\s+(?P<rest>.*\S)\s*$"
)
_KV = re.compile(r"\((\w+):([^)]*)\)")
_CRED = re.compile(r"^(?:(?P<domain>[^\\\s]+)\\)?(?P<user>[^:\s]+):(?P<secret>.*)$")
_STATUS = re.compile(r"\b(STATUS_[A-Z0-9_]+)\b")
_PERM = re.compile(r"^(READ|WRITE|READ,WRITE)$")
_HEXHASH = re.compile(r"^[a-fA-F0-9]{32}(:[a-fA-F0-9]{32})?$")


def _secret_type(secret: str) -> str:
    return "ntlm" if _HEXHASH.match(secret) else "password"


class NetExecParser:
    name = "netexec"
    max_bytes = 25 * 1024 * 1024

    def detect(self, filename: str, head: bytes) -> bool:
        text = _ANSI.sub("", head.decode("utf-8", errors="replace"))
        for line in text.splitlines():
            m = _LINE.match(line)
            if m and m["rest"].lstrip().startswith(("[*]", "[+]", "[-]")):
                return True
        return False

    def parse(self, path: Path) -> Iterator[Record]:
        yield from self._iter_records(path.read_text(encoding="utf-8", errors="replace"))

    def _iter_records(self, text: str) -> Iterator[Record]:
        text = _ANSI.sub("", text)
        seen_hosts: set[str] = set()
        seen_services: set[tuple[str, int]] = set()
        share_ctx: tuple[str, int] | None = None
        users_ctx: tuple[str, int] | None = None

        for lineno, line in enumerate(text.splitlines(), 1):
            m = _LINE.match(line)
            if not m:
                share_ctx = users_ctx = None
                continue
            ip = m["ip"]
            port = int(m["port"])
            host = m["host"]
            rest = m["rest"].strip()
            loc = f"line {lineno}"
            href = HostRef(ip=ip)

            if ip not in seen_hosts:
                seen_hosts.add(ip)
                names = [HostName(name=host, kind="netbios")] if host not in ("", "-") else []
                yield HostRecord(ip=ip, names=names, locator=loc)
            if rest.startswith("[") and (ip, port) not in seen_services:
                seen_services.add((ip, port))
                yield ServiceRecord(
                    host=href,
                    port=port,
                    proto="tcp",
                    state="open",
                    name=m["proto"].lower(),
                    locator=loc,
                )

            if rest.startswith("[*]"):
                share_ctx = users_ctx = None
                yield from self._info(href, rest[3:].strip(), loc)
                if "enumerated shares" in rest.lower():
                    share_ctx = (ip, port)
            elif rest.startswith("[+]"):
                share_ctx = None
                if "enumerated domain user" in rest.lower():
                    users_ctx = (ip, port)
                else:
                    users_ctx = None
                    yield from self._success(href, rest[3:].strip(), loc)
            elif rest.startswith("[-]"):
                share_ctx = users_ctx = None
                yield from self._failure(href, ip, m["proto"], rest[3:].strip(), loc)
            elif share_ctx == (ip, port):
                yield from self._share(href, port, rest, loc)
            elif users_ctx == (ip, port):
                yield from self._user_row(rest, loc)

    def _info(self, href: HostRef, msg: str, loc: str) -> Iterator[Record]:
        info = dict(_KV.findall(msg))
        os_text = msg.split("(")[0].strip()
        if os_text and "enumerated" not in os_text.lower():
            yield FactRecord(entity=href, key="host.os", value=os_text, locator=loc)
        if info.get("domain"):
            yield FactRecord(entity=href, key="ad.domain", value=info["domain"], locator=loc)
        if "signing" in info:
            yield FactRecord(
                entity=href,
                key="smb.signing_required",
                value=info["signing"].strip().lower() == "true",
                locator=loc,
            )
        if "SMBv1" in info:
            yield FactRecord(
                entity=href,
                key="smb.smbv1",
                value=info["SMBv1"].strip().lower() == "true",
                locator=loc,
            )

    def _success(self, href: HostRef, msg: str, loc: str) -> Iterator[Record]:
        pwned = "(Pwn3d!)" in msg
        cred = msg.replace("(Pwn3d!)", "").strip()
        cm = _CRED.match(cred)
        if not cm:
            return
        secret = cm["secret"].strip()
        yield CredentialRecord(
            username=cm["user"],
            domain=cm["domain"],
            secret_type=_secret_type(secret),
            secret=secret or None,
            locator=loc,
        )
        if pwned:
            yield FactRecord(entity=href, key="smb.admin_access", value=True, locator=loc)

    def _failure(self, href: HostRef, ip: str, proto: str, msg: str, loc: str) -> Iterator[Record]:
        code_m = _STATUS.search(msg)
        code = code_m.group(1) if code_m else None
        cred = (msg[: code_m.start()] if code_m else msg).strip()
        cm = _CRED.match(cred)
        if not cm:
            return
        secret = cm["secret"].strip()
        yield AttemptRecord(
            tool="netexec",
            target=ip,
            technique=f"{proto.lower()}-auth",
            result="fail",
            host=href,
            credential=CredentialRef(
                username=cm["user"],
                domain=cm["domain"],
                secret_type=_secret_type(secret),
                secret=secret or None,
            ),
            note=code,
            locator=loc,
        )

    def _share(self, href: HostRef, port: int, rest: str, loc: str) -> Iterator[Record]:
        if rest.lower().startswith("share") or set(rest.replace(" ", "")) <= {"-"}:
            return  # header or separator row
        parts = rest.split()
        name = parts[0]
        permissions = None
        remark_from = 1
        if len(parts) > 1 and _PERM.match(parts[1]):
            permissions = parts[1]
            remark_from = 2
        remark = " ".join(parts[remark_from:]) or None
        yield FactRecord(
            entity=ServiceRef(host=href, port=port, proto="tcp"),
            key="smb.share",
            value={"name": name, "permissions": permissions, "remark": remark},
            locator=loc,
        )

    def _user_row(self, rest: str, loc: str) -> Iterator[Record]:
        um = re.match(r"^(?:(?P<domain>[^\\\s]+)\\)?(?P<user>\S+)", rest)
        if um and um["user"]:
            yield AccountRecord(domain=um["domain"], name=um["user"], kind="user", locator=loc)
