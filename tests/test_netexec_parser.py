"""NetExec (nxc) text-log parser.

Fixtures are synthetic, built from the documented NetExec columnar format (see the fixtures
README) and awaiting validation against real captures.
"""

from pathlib import Path

from pentest_state.parsers.netexec import NetExecParser

FIX = Path(__file__).parent / "fixtures" / "netexec"


def parse(name: str) -> list:
    return list(NetExecParser().parse(FIX / name))


def of(records: list, kind: str) -> list:
    return [r for r in records if r.type == kind]


def facts(records: list, key: str) -> list:
    return [r for r in records if r.type == "fact" and r.key == key]


# ---- detection -------------------------------------------------------------


def test_detect_recognizes_a_netexec_log() -> None:
    assert NetExecParser().detect("run.log", (FIX / "smb_sweep.log").read_bytes()[:4096])


def test_detect_ignores_xml() -> None:
    assert not NetExecParser().detect("scan.xml", b"<?xml version='1.0'?><nmaprun>")


# ---- host discovery / signing ----------------------------------------------


def test_sweep_hosts_and_signing() -> None:
    r = parse("smb_sweep.log")
    assert {h.ip for h in of(r, "host")} == {"10.10.10.10", "10.10.10.20", "10.10.10.30"}
    signing = {f.entity.ip: f.value for f in facts(r, "smb.signing_required")}
    assert signing == {"10.10.10.10": True, "10.10.10.20": False, "10.10.10.30": False}
    smbv1 = {f.entity.ip: f.value for f in facts(r, "smb.smbv1")}
    assert smbv1["10.10.10.20"] is True
    assert {f.value for f in facts(r, "ad.domain")} == {"CORP.LOCAL"}
    assert any(f.value.startswith("Windows") for f in facts(r, "host.os"))


# ---- auth: success / failure / ANSI ----------------------------------------


def test_auth_success_yields_credentials_and_admin_fact() -> None:
    r = parse("smb_auth.log")
    creds = {c.username: c for c in of(r, "credential")}
    assert set(creds) == {"administrator", "svc_backup"}
    assert creds["administrator"].secret == "Passw0rd123!"
    assert creds["administrator"].secret_type == "password"
    assert creds["administrator"].domain == "corp.local"
    assert creds["svc_backup"].secret_type == "ntlm"
    # Pwn3d! marks admin access on the host.
    assert len(facts(r, "smb.admin_access")) == 2


def test_auth_failures_yield_attempts_with_status_codes() -> None:
    r = parse("smb_auth.log")
    fails = {a.credential.username: a for a in of(r, "attempt")}
    assert set(fails) == {"bob", "olduser"}
    assert all(a.result == "fail" for a in fails.values())
    assert fails["bob"].note == "STATUS_LOGON_FAILURE"
    assert fails["olduser"].note == "STATUS_ACCOUNT_DISABLED"
    # The attempted secret rides along for the in-memory failure-link check at ingest.
    assert fails["bob"].credential.secret == "Summer2024!"


def test_ansi_codes_are_stripped() -> None:
    raw = (FIX / "smb_auth.log").read_bytes()
    assert b"\x1b[" in raw  # the fixture really does contain ANSI
    # Parsing still finds the credentials, so the colour codes did not break the columns.
    assert {c.username for c in of(parse("smb_auth.log"), "credential")} == {
        "administrator",
        "svc_backup",
    }


# ---- shares ----------------------------------------------------------------


def test_share_enumeration_yields_service_facts() -> None:
    r = parse("smb_shares.log")
    shares = {f.value["name"]: f for f in facts(r, "smb.share")}
    assert set(shares) == {"ADMIN$", "C$", "IPC$", "SYSVOL"}
    assert shares["C$"].value["permissions"] == "READ,WRITE"
    assert shares["ADMIN$"].value["permissions"] is None
    # Shares attach to the SMB service on the host.
    cshare = shares["C$"]
    assert cshare.entity.kind == "service"
    assert cshare.entity.host.ip == "10.10.10.10"
    assert cshare.entity.port == 445


# ---- multi-protocol / robustness -------------------------------------------


def test_multi_protocol_lines_all_parse() -> None:
    r = parse("multi_protocol.log")
    users = {c.username for c in of(r, "credential")}
    assert users == {"svc_ldap", "administrator"}  # LDAP + WINRM successes
    fails = {a.credential.username for a in of(r, "attempt")}
    assert fails == {"guest"}  # RDP failure
    assert facts(r, "smb.signing_required")  # SMB info line still parsed


def test_banner_and_malformed_lines_are_skipped() -> None:
    # The leading "Running nxc against 1 target" banner is not columnar and is ignored.
    r = parse("multi_protocol.log")
    assert all(h.ip for h in of(r, "host"))  # no bogus host from the banner
    # A free-form string with no columnar lines yields nothing, and does not raise.

    assert list(NetExecParser()._iter_records("just some prose\nnot a log\n")) == []


def test_users_block_yields_accounts() -> None:
    # --users output: a success banner then DOMAIN\user rows.
    text = (
        "SMB  10.10.10.10  445  DC01  [+] Enumerated domain user(s)\n"
        "SMB  10.10.10.10  445  DC01  CORP.LOCAL\\Administrator  badpwdcount: 0\n"
        "SMB  10.10.10.10  445  DC01  CORP.LOCAL\\jdoe  badpwdcount: 1\n"
    )
    accounts = list(NetExecParser()._iter_records(text))
    names = {a.name for a in accounts if a.type == "account"}
    assert names == {"administrator", "jdoe"}
