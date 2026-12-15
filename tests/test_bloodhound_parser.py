"""BloodHound CE parser: real published collections in, records out.

Fixtures are real SharpHound CE and bloodhound-python CE outputs (see the fixtures
README). ad_sampledata.zip is a three-domain forest collected three times, so counts are
asserted on the unique set per domain.
"""

import io
import zipfile
from pathlib import Path

import pytest

from pentest_state.parsers.bloodhound import BloodHoundParser

FIXTURES = Path(__file__).parent / "fixtures" / "third_party" / "bloodhound-ce"
AD = FIXTURES / "ad_sampledata.zip"
NORTH = FIXTURES / "bh_north_bloodhoundpy.zip"


def parse(path: Path) -> list:
    return list(BloodHoundParser().parse(path))


def hosts(records: list) -> list:
    return [r for r in records if r.type == "host"]


def accounts(records: list) -> list:
    return [r for r in records if r.type == "account"]


def domains(records: list) -> list:
    return [r for r in records if r.type == "domain"]


def facts(records: list) -> list:
    return [r for r in records if r.type == "fact"]


def host_names(records: list) -> set[str]:
    return {r.names[0].name for r in hosts(records) if r.names}


# ---- detection -------------------------------------------------------------


def test_detect_recognizes_a_bloodhound_zip() -> None:
    head = AD.read_bytes()[:4096]
    assert BloodHoundParser().detect("ad_sampledata.zip", head)


def test_detect_ignores_non_zip() -> None:
    assert not BloodHoundParser().detect("scan.xml", b"<nmaprun>")


# ---- counts ----------------------------------------------------------------


def test_phantom_corp_counts() -> None:
    records = parse(AD)
    # 20 distinct computer FQDNs (what the ingest layer would create as hosts).
    phantom_hosts = {n for n in host_names(records) if n.endswith(".phantom.corp")}
    phantom_accounts = {a.name for a in accounts(records) if a.domain == "phantom.corp"}
    domain_names = {d.name for d in domains(records)}
    assert len(phantom_hosts) == 20
    assert len(phantom_accounts) == 52
    assert "phantom.corp" in domain_names
    # The forest has three domains; each is emitted once despite three snapshots.
    assert domain_names == {"phantom.corp", "ghost.corp", "wraith.corp"}


def test_north_sevenkingdoms_counts() -> None:
    records = parse(NORTH)
    north_hosts = {n for n in host_names(records) if n.endswith(".north.sevenkingdoms.local")}
    north_accounts = {a.name for a in accounts(records) if a.domain == "north.sevenkingdoms.local"}
    # One user object has no samaccountname and is skipped; 16 real accounts remain.
    assert len(north_hosts) == 2
    assert len(north_accounts) == 16
    assert {d.name for d in domains(records)} == {"north.sevenkingdoms.local"}


# ---- facts -----------------------------------------------------------------


def test_computer_facts_include_dc_and_os() -> None:
    f = facts(parse(NORTH))
    assert any(x.key == "ad.is_dc" and x.value is True for x in f)
    assert any(x.key == "ad.operating_system" and x.value for x in f)


def test_domain_trust_fact() -> None:
    f = facts(parse(NORTH))
    trusts = [x for x in f if x.key == "ad.trust"]
    assert trusts
    assert any("sevenkingdoms.local" in str(x.value).lower() for x in trusts)


def test_user_sensitive_flag_facts() -> None:
    # The forest has AS-REP-roastable and delegation accounts; at least one sensitive flag fires.
    keys = {x.key for x in facts(parse(AD))}
    assert keys & {
        "ad.user.dontreqpreauth",
        "ad.user.unconstrained_delegation",
        "ad.user.trusted_to_auth",
        "ad.user.has_spn",
        "ad.user.admincount",
    }


def test_group_admin_tier_fact() -> None:
    f = facts(parse(AD))
    admin = [x for x in f if x.key == "ad.admin_group"]
    assert admin
    tiers = {str(x.value.get("tier")) for x in admin if isinstance(x.value, dict)}
    assert "domain admins" in {t.lower() for t in tiers}


def test_certificate_services_facts_present() -> None:
    keys = {x.key for x in facts(parse(AD))}
    assert "ad.enterprise_ca" in keys
    assert keys & {"ad.cert_template", "ad.esc1"}


# ---- robustness ------------------------------------------------------------


def _zip_bytes(members: dict[str, bytes]) -> bytes:
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w") as z:
        for name, data in members.items():
            z.writestr(name, data)
    return buf.getvalue()


def test_legacy_without_meta_is_rejected(tmp_path: Path) -> None:
    # Pre-CE output: a JSON type file with no meta block.
    legacy = _zip_bytes({"20200101_computers.json": b'{"computers": []}'})
    path = tmp_path / "legacy.zip"
    path.write_bytes(legacy)
    with pytest.raises(ValueError, match="(?i)meta|legacy|community"):
        list(BloodHoundParser().parse(path))


def test_corrupt_zip_is_rejected(tmp_path: Path) -> None:
    path = tmp_path / "corrupt.zip"
    path.write_bytes(b"PK\x03\x04 this is not really a zip")
    with pytest.raises(ValueError):
        list(BloodHoundParser().parse(path))


def test_zip_of_zips_is_flattened(tmp_path: Path) -> None:
    outer = _zip_bytes({"north.zip": NORTH.read_bytes()})
    path = tmp_path / "outer.zip"
    path.write_bytes(outer)
    records = parse(path)
    north_hosts = {n for n in host_names(records) if n.endswith(".north.sevenkingdoms.local")}
    assert len(north_hosts) == 2
