"""Parser registry. Built-in parsers are listed in BUILTIN; tests add their own temporarily."""

from collections.abc import Iterator
from contextlib import contextmanager

from vektore.parsers.base import Parser
from vektore.parsers.bloodhound import BloodHoundParser
from vektore.parsers.netexec import NetExecParser
from vektore.parsers.nmap import NmapXmlParser

HEAD_BYTES = 4096

BUILTIN: list[Parser] = [NmapXmlParser(), NetExecParser(), BloodHoundParser()]

_registered: list[Parser] = list(BUILTIN)


def all_parsers() -> list[Parser]:
    return list(_registered)


def find_parser(name: str) -> Parser | None:
    for parser in _registered:
        if parser.name == name:
            return parser
    return None


def detect_parser(filename: str, head: bytes) -> Parser | None:
    for parser in _registered:
        if parser.detect(filename, head):
            return parser
    return None


@contextmanager
def register_parser(parser: Parser) -> Iterator[Parser]:
    _registered.append(parser)
    try:
        yield parser
    finally:
        _registered.remove(parser)
