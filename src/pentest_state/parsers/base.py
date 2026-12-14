"""Parser SDK.

A parser turns one uploaded file into a stream of records. Records name entities by
natural key (an IP, a hostname, a port on a host, a domain name) and never by database
id. Every record carries a locator: the line, xpath or JSON path it came from, so the
fact it produces can be traced back to the evidence.

Host, service and fact records may carry observed_at: the time the tool made the
observation, read from the tool output. Current state is derived from the newest
observation, so always set it when the output has a timestamp.

Emit an entity before anything that refers to it: a HostRecord before its ServiceRecords,
a ServiceRecord before facts about that service.
"""

import re
from collections.abc import Iterator
from datetime import datetime
from pathlib import Path
from typing import Annotated, Any, Literal, Protocol

from pydantic import BaseModel, ConfigDict, Field, TypeAdapter, field_validator, model_validator

FACT_KEY_RE = re.compile(r"^[a-z0-9_]+(\.[a-z0-9_]+)*$")

Proto = Literal["tcp", "udp", "sctp"]
Port = Annotated[int, Field(ge=0, le=65535)]
AccountKindName = Literal["user", "group", "computer"]
SecretTypeName = Literal["password", "ntlm", "aes", "hash", "ticket", "ssh_key", "none"]
AttemptResultName = Literal["success", "fail", "untested"]


def normalize_name(name: str) -> str:
    return name.strip().rstrip(".").lower()


class _Strict(BaseModel):
    model_config = ConfigDict(extra="forbid")


class HostName(_Strict):
    name: str = Field(min_length=1)
    kind: Literal["fqdn", "netbios", "dns", "user"] = "fqdn"

    @field_validator("name")
    @classmethod
    def _norm(cls, v: str) -> str:
        return normalize_name(v)


class HostRef(_Strict):
    kind: Literal["host"] = "host"
    ip: str | None = None
    name: str | None = None

    @field_validator("name")
    @classmethod
    def _norm(cls, v: str | None) -> str | None:
        return normalize_name(v) if v else None

    @model_validator(mode="after")
    def _one_required(self) -> "HostRef":
        if not self.ip and not self.name:
            raise ValueError("HostRef needs an ip or a name")
        return self

    def label(self) -> str:
        return self.ip or self.name or "?"


class ServiceRef(_Strict):
    kind: Literal["service"] = "service"
    host: HostRef
    port: Port
    proto: Proto

    def label(self) -> str:
        return f"{self.host.label()}:{self.port}/{self.proto}"


class DomainRef(_Strict):
    kind: Literal["domain"] = "domain"
    name: str = Field(min_length=1)

    @field_validator("name")
    @classmethod
    def _norm(cls, v: str) -> str:
        return normalize_name(v)


class AccountRef(_Strict):
    kind: Literal["account"] = "account"
    domain: str | None = None
    name: str = Field(min_length=1)
    account_kind: AccountKindName = "user"

    @field_validator("domain", "name")
    @classmethod
    def _norm(cls, v: str | None) -> str | None:
        return normalize_name(v) if v else None


class EngagementRef(_Strict):
    kind: Literal["engagement"] = "engagement"


EntityRef = Annotated[
    HostRef | ServiceRef | DomainRef | AccountRef | EngagementRef, Field(discriminator="kind")
]


class CredentialRef(_Strict):
    username: str = Field(min_length=1)
    domain: str | None = None
    secret_type: SecretTypeName
    secret: str | None = None

    @field_validator("username", "domain")
    @classmethod
    def _norm(cls, v: str | None) -> str | None:
        return normalize_name(v) if v else None


class HostRecord(_Strict):
    type: Literal["host"] = "host"
    ip: str | None = None
    names: list[HostName] = Field(default_factory=list)
    observed_at: datetime | None = None
    locator: str

    @model_validator(mode="after")
    def _one_required(self) -> "HostRecord":
        if not self.ip and not self.names:
            raise ValueError("HostRecord needs an ip or at least one name")
        return self

    def ref(self) -> HostRef:
        return HostRef(ip=self.ip, name=None if self.ip else self.names[0].name)


class ServiceRecord(_Strict):
    type: Literal["service"] = "service"
    host: HostRef
    port: Port
    proto: Proto
    state: str = Field(min_length=1, max_length=16)
    name: str | None = None
    product: str | None = None
    version: str | None = None
    observed_at: datetime | None = None
    locator: str


class FactRecord(_Strict):
    type: Literal["fact"] = "fact"
    entity: EntityRef
    key: str
    value: Any = None
    observed_at: datetime | None = None
    locator: str

    @field_validator("key")
    @classmethod
    def _key(cls, v: str) -> str:
        if not FACT_KEY_RE.fullmatch(v):
            raise ValueError("fact key must be dotted lowercase, e.g. smb.signing")
        return v


class DomainRecord(_Strict):
    type: Literal["domain"] = "domain"
    name: str = Field(min_length=1)
    netbios: str | None = None
    sid: str | None = None
    locator: str

    @field_validator("name")
    @classmethod
    def _norm(cls, v: str) -> str:
        return normalize_name(v)


class AccountRecord(_Strict):
    type: Literal["account"] = "account"
    domain: str | None = None
    name: str = Field(min_length=1)
    kind: AccountKindName = "user"
    sid: str | None = None
    host: HostRef | None = None
    locator: str

    @field_validator("domain", "name")
    @classmethod
    def _norm(cls, v: str | None) -> str | None:
        return normalize_name(v) if v else None


class CredentialRecord(_Strict):
    type: Literal["credential"] = "credential"
    username: str = Field(min_length=1)
    domain: str | None = None
    secret_type: SecretTypeName
    secret: str | None = None
    locator: str

    @field_validator("username", "domain")
    @classmethod
    def _norm(cls, v: str | None) -> str | None:
        return normalize_name(v) if v else None

    def ref(self) -> CredentialRef:
        return CredentialRef(
            username=self.username,
            domain=self.domain,
            secret_type=self.secret_type,
            secret=self.secret,
        )


class AttemptRecord(_Strict):
    type: Literal["attempt"] = "attempt"
    tool: str = Field(min_length=1)
    target: str = Field(min_length=1)
    technique: str = Field(min_length=1)
    result: AttemptResultName
    host: HostRef | None = None
    credential: CredentialRef | None = None
    timestamp: datetime | None = None
    note: str | None = None
    locator: str

    @field_validator("credential", mode="before")
    @classmethod
    def _tuple_to_ref(cls, v: object) -> object:
        if isinstance(v, tuple | list):
            username, domain, secret_type, secret = v
            return CredentialRef(
                username=username, domain=domain, secret_type=secret_type, secret=secret
            )
        return v


Record = (
    HostRecord
    | ServiceRecord
    | FactRecord
    | DomainRecord
    | AccountRecord
    | CredentialRecord
    | AttemptRecord
)

RecordAdapter: TypeAdapter[Record] = TypeAdapter(Annotated[Record, Field(discriminator="type")])


class Parser(Protocol):
    """What a parser plugin provides.

    A parser may also define ``max_bytes``: an upload size limit tighter than the
    server-wide one, for formats it must hold in memory.
    """

    name: str

    def detect(self, filename: str, head: bytes) -> bool:
        """Return True if this parser handles a file with this name and these first bytes."""
        ...

    def parse(self, path: Path) -> Iterator[Record]:
        """Yield records from the file. Raise ValueError on malformed input."""
        ...
