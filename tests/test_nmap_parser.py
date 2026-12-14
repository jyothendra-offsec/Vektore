"""nmap -oX parser, tested against real scan files from python-libnmap."""

from datetime import datetime
from pathlib import Path

import pytest

from pentest_state.parsers import detect_parser, find_parser
from pentest_state.parsers.base import FactRecord, HostRecord, HostRef, ServiceRecord, ServiceRef
from pentest_state.parsers.nmap import NmapXmlParser

FIXTURES = Path(__file__).parent / "fixtures" / "third_party" / "python-libnmap"
DIONAEA = FIXTURES / "dionaea_scan.xml"
BANNER = FIXTURES / "1_hosts_banner_ports.xml"
DOWN = FIXTURES / "1_hosts_down.xml"


def parse(path: Path) -> list:  # noqa: ANN401
    return list(NmapXmlParser().parse(path))


def hosts(records: list) -> list[HostRecord]:
    return [r for r in records if isinstance(r, HostRecord)]


def services(records: list) -> list[ServiceRecord]:
    return [r for r in records if isinstance(r, ServiceRecord)]


def facts(records: list, key: str | None = None) -> list[FactRecord]:
    return [r for r in records if isinstance(r, FactRecord) and (key is None or r.key == key)]


def fact(records: list, key: str, entity: object | None = None) -> FactRecord:
    matches = [f for f in facts(records, key) if entity is None or f.entity == entity]
    assert len(matches) == 1, f"{key}: {len(matches)} matches"
    return matches[0]


def test_xml_uploads_are_capped_until_streaming_parse() -> None:
    assert NmapXmlParser().max_bytes == 25 * 1024 * 1024


def test_registered_and_detected() -> None:
    assert find_parser("nmap-xml") is not None
    for path in (DIONAEA, BANNER, DOWN):
        head = path.read_bytes()[:4096]
        assert detect_parser(path.name, head).name == "nmap-xml"
    assert detect_parser("x.xml", b"<?xml version='1.0'?><root/>") is None
    assert detect_parser("x.txt", b"LINES\n") is None


def test_dionaea_host_identity_and_time() -> None:
    records = parse(DIONAEA)
    (host,) = hosts(records)
    assert host.ip == "172.28.1.3"
    assert [(n.name, n.kind) for n in host.names] == [
        ("dionaea", "user"),
        ("dionaea.libnmap-testing_testing_net", "dns"),
    ]
    assert host.observed_at == datetime(2020, 11, 22, 17, 14, 33)
    assert host.locator == "/nmaprun/host[1]"


def test_dionaea_services() -> None:
    records = parse(DIONAEA)
    svcs = {s.port: s for s in services(records)}
    assert len(svcs) == 16
    assert all(s.state == "open" and s.proto == "tcp" for s in svcs.values())
    assert svcs[21].locator == "/nmaprun/host[1]/ports/port[1]"
    assert (svcs[21].name, svcs[21].product) == ("ftp", "Synology DiskStation NAS ftpd")
    assert (svcs[3306].product, svcs[3306].version) == ("MySQL", "5.7.16")
    assert svcs[443].name == "https"
    assert svcs[1723].product is None
    assert all(s.observed_at == datetime(2020, 11, 22, 17, 14, 33) for s in svcs.values())


def test_dionaea_derived_facts() -> None:
    records = parse(DIONAEA)
    host = HostRef(ip="172.28.1.3")
    assert fact(records, "smb.signing_required", host).value is False
    assert fact(records, "smb.signing_mode", host).value == "disabled"
    assert fact(records, "smb.signing_required", host).locator == (
        "/nmaprun/host[1]/hostscript/script[@id='smb-security-mode']"
    )
    assert fact(records, "smb.os", host).value == "Windows 5.1"
    assert fact(records, "smb.computer_name", host).value == "HOMEUSER-3AF6FE"
    assert fact(records, "smb.domain", host).value == "WORKGROUP"
    assert fact(records, "os.name", host).value == "Linux 4.15 - 5.6"
    assert fact(records, "os.accuracy", host).value == 100
    assert fact(records, "os.family", host).value == "Linux"
    assert fact(records, "os.name", host).locator == "/nmaprun/host[1]/os/osmatch[1]"
    assert fact(records, "net.mac", host).value == "02:42:AC:1C:01:03"
    assert fact(records, "host.uptime_seconds", host).value == 4190117
    assert fact(records, "host.distance", host).value == 1


def test_dionaea_script_facts_keep_structure() -> None:
    records = parse(DIONAEA)
    host = HostRef(ip="172.28.1.3")
    ms17 = fact(records, "nse.smb_vuln_ms17_010", host).value
    assert ms17["CVE-2017-0143"]["state"] == "VULNERABLE"
    assert fact(records, "nse.smb_protocols", host).value == {
        "dialects": ["NT LM 0.12 (SMBv1) [dangerous, but default]"]
    }
    memcached = ServiceRef(host=host, port=11211, proto="tcp")
    vulners = fact(records, "nse.vulners", memcached).value
    assert vulners["cpe:/a:memcached:memcached:1.4.25"][0]["id"] == "CVE-2016-8705"
    assert fact(records, "service.cpe", memcached).value == ["cpe:/a:memcached:memcached:1.4.25"]
    https = ServiceRef(host=host, port=443, proto="tcp")
    assert fact(records, "service.tunnel", https).value == "ssl"
    banner = fact(records, "nse.banner", ServiceRef(host=host, port=21, proto="tcp"))
    assert banner.value == "220 DiskStation FTP server ready."
    assert banner.locator == "/nmaprun/host[1]/ports/port[1]/script[@id='banner']"


def test_dionaea_hints_hops_and_prescripts_are_not_hosts() -> None:
    records = parse(DIONAEA)
    assert len(hosts(records)) == 1
    for record in records:
        assert record.locator.startswith("/nmaprun/host[1]")
    assert not any("172.28.0.1" in str(f.value) for f in facts(records) if f.key.startswith("net."))


def test_banner_ports_keep_closed_state() -> None:
    records = parse(BANNER)
    (host,) = hosts(records)
    assert host.ip == "127.0.0.1"
    assert [(n.name, n.kind) for n in host.names] == [("localhost2", "user")]
    svcs = {s.port: s for s in services(records)}
    assert {p: s.state for p, s in svcs.items()} == {
        22: "open",
        25: "open",
        80: "closed",
        443: "closed",
    }
    assert (svcs[22].product, svcs[22].version) == ("OpenSSH", "5.3")
    assert svcs[25].name == "smtp"
    assert svcs[80].product is None
    assert fact(
        records, "service.extrainfo", ServiceRef(host=host.ref(), port=22, proto="tcp")
    ).value == ("protocol 2.0")


def test_host_with_only_extraports_has_no_services() -> None:
    records = parse(DOWN)
    (host,) = hosts(records)
    assert host.ip == "10.1.1.1"
    assert host.names == []
    assert services(records) == []
    assert host.observed_at == datetime(2013, 4, 4, 18, 55, 55)


def test_down_host_is_skipped(tmp_path: Path) -> None:
    text = DOWN.read_text()
    assert '<status state="up"' in text
    hostile = tmp_path / "down.xml"
    hostile.write_text(
        text.replace(
            '<status state="up" reason="reset"/>', '<status state="down" reason="no-response"/>'
        )
    )
    assert parse(hostile) == []


def test_doctype_accepted_but_entities_and_external_dtd_rejected(tmp_path: Path) -> None:
    assert "<!DOCTYPE nmaprun>" in DIONAEA.read_text()
    assert hosts(parse(DIONAEA))

    with_entity = tmp_path / "entity.xml"
    with_entity.write_text(
        '<?xml version="1.0"?><!DOCTYPE nmaprun [<!ENTITY x "y">]>'
        '<nmaprun scanner="nmap" start="1"><host><status state="up"/>'
        '<address addr="10.0.0.1" addrtype="ipv4"/></host></nmaprun>'
    )
    with pytest.raises(ValueError, match="entit"):
        parse(with_entity)

    external = tmp_path / "external.xml"
    external.write_text(
        '<?xml version="1.0"?><!DOCTYPE nmaprun SYSTEM "http://127.0.0.1:1/nmap.dtd">'
        '<nmaprun scanner="nmap" start="1"></nmaprun>'
    )
    with pytest.raises(ValueError, match="external"):
        parse(external)


def test_malformed_and_foreign_xml_raise_value_error(tmp_path: Path) -> None:
    broken = tmp_path / "broken.xml"
    broken.write_text("<nmaprun><host>")
    with pytest.raises(ValueError):
        parse(broken)
    foreign = tmp_path / "foreign.xml"
    foreign.write_text('<?xml version="1.0"?><report/>')
    with pytest.raises(ValueError, match="nmaprun"):
        parse(foreign)
