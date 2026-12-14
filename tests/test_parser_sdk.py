from pathlib import Path

import pytest
from pydantic import ValidationError

from pentest_state.parsers import detect_parser, find_parser, register_parser
from pentest_state.parsers.base import (
    FactRecord,
    HostName,
    HostRecord,
    HostRef,
    Record,
    ServiceRecord,
    ServiceRef,
)


def test_host_record_needs_ip_or_name() -> None:
    with pytest.raises(ValidationError):
        HostRecord(locator="/x")
    HostRecord(ip="10.0.0.1", locator="/x")
    HostRecord(names=[HostName(name="a.b", kind="fqdn")], locator="/x")


def test_host_record_normalizes() -> None:
    rec = HostRecord(
        ip="10.0.0.1", names=[HostName(name="DC01.Corp.Example.", kind="fqdn")], locator="/x"
    )
    assert rec.names[0].name == "dc01.corp.example"


def test_service_record_validates_port_and_proto() -> None:
    with pytest.raises(ValidationError):
        ServiceRecord(
            host=HostRef(ip="10.0.0.1"), port=70000, proto="tcp", state="open", locator="/x"
        )
    with pytest.raises(ValidationError):
        ServiceRecord(
            host=HostRef(ip="10.0.0.1"), port=445, proto="icmp", state="open", locator="/x"
        )


def test_fact_record_keys_are_dotted_lowercase() -> None:
    with pytest.raises(ValidationError):
        FactRecord(entity=HostRef(ip="10.0.0.1"), key="SMB Signing", value=False, locator="/x")
    rec = FactRecord(
        entity=ServiceRef(host=HostRef(ip="10.0.0.1"), port=445, proto="tcp"),
        key="smb.signing",
        value=False,
        locator="/x",
    )
    assert rec.key == "smb.signing"


def test_every_record_has_locator() -> None:
    for cls in Record.__args__:  # type: ignore[attr-defined]
        assert "locator" in cls.model_fields
        assert cls.model_fields["locator"].is_required()


class FakeParser:
    name = "fake"

    def detect(self, filename: str, head: bytes) -> bool:
        return head.startswith(b"FAKE")

    def parse(self, path: Path):  # noqa: ANN201
        yield HostRecord(ip="10.0.0.1", locator="line 1")


def test_register_find_and_detect() -> None:
    parser = FakeParser()
    with register_parser(parser):
        assert find_parser("fake") is parser
        assert detect_parser("anything.bin", b"FAKE data") is parser
        assert detect_parser("anything.bin", b"nope") is None
    assert find_parser("fake") is None
