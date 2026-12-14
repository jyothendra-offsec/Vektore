"""The matcher evaluates rules against the model and yields findings with resolved commands."""

from datetime import datetime, timedelta
from pathlib import Path

import pytest
from sqlalchemy.orm import Session

from pentest_state.parsers.base import (
    AttemptRecord,
    CredentialRef,
    FactRecord,
    HostName,
    HostRecord,
    HostRef,
    ServiceRecord,
)
from pentest_state.rules.loader import load_rules_from_text
from pentest_state.rules.matcher import evaluate
from pentest_state.services.ingest import ingest_records
from pentest_state.services.scope import ScopeMatcher
from pentest_state.storage.evidence import EvidenceStore
from pentest_state.storage.registry import (
    ScopeItem,
    create_engagement,
    get_engine,
    reset_engine_cache,
)

SCOPE = ScopeMatcher([ScopeItem("cidr", "10.0.0.0/24"), ScopeItem("domain", "*.corp.example")])


@pytest.fixture
def session(tmp_path: Path) -> Session:
    reset_engine_cache()
    create_engagement(tmp_path, "acme", "ACME", ["10.0.0.0/24", "corp.example"])
    return Session(get_engine(tmp_path, "acme"))


def ingest(session: Session, tmp_path: Path, records: list, raw: bytes = b"x") -> None:
    store = EvidenceStore(tmp_path / "acme")
    if session.in_transaction():
        session.commit()
    with session.begin():
        ev = store.save(session, raw, "f", None, parser_name="nmap-xml")
        ingest_records(session, ev, records, SCOPE)


def rule(text: str):  # noqa: ANN201
    (r,) = load_rules_from_text(text)
    return [r]


def ids(findings) -> list[str]:  # noqa: ANN001
    return [f.rule_id for f in findings]


def test_host_open_port_and_lacks_fact(session: Session, tmp_path: Path) -> None:
    ingest(
        session,
        tmp_path,
        [
            HostRecord(ip="10.0.0.5", locator="/h1"),
            ServiceRecord(
                host=HostRef(ip="10.0.0.5"), port=445, proto="tcp", state="open", locator="/s"
            ),
            HostRecord(ip="10.0.0.6", locator="/h2"),
            ServiceRecord(
                host=HostRef(ip="10.0.0.6"), port=80, proto="tcp", state="open", locator="/s2"
            ),
        ],
    )
    rules = rule(
        "id: smb-signing-unchecked\ntitle: T\nscope: host\n"
        "when:\n  - host.has_open_port: 445\n  - host.lacks_fact: smb.signing\n"
        "advice: check signing\ncommand: nxc smb {host}\n"
    )
    findings = evaluate(session, rules)
    assert ids(findings) == ["smb-signing-unchecked"]
    assert findings[0].entity_label == "10.0.0.5"
    assert findings[0].command == "nxc smb 10.0.0.5"


def test_lacks_fact_is_satisfied_once_fact_present(session: Session, tmp_path: Path) -> None:
    ingest(
        session,
        tmp_path,
        [
            HostRecord(ip="10.0.0.5", locator="/h1"),
            ServiceRecord(
                host=HostRef(ip="10.0.0.5"), port=445, proto="tcp", state="open", locator="/s"
            ),
            FactRecord(entity=HostRef(ip="10.0.0.5"), key="smb.signing", value=False, locator="/f"),
        ],
    )
    unchecked = rule(
        "id: u\ntitle: T\nscope: host\nwhen:\n  - host.has_open_port: 445\n  - host.lacks_fact: smb.signing\nadvice: a\n"
    )
    assert evaluate(session, unchecked) == []
    disabled = rule(
        "id: smb-signing-disabled\ntitle: T\nscope: host\nkind: weakness\nseverity: medium\n"
        "when:\n  - host.fact_equals: {key: smb.signing, value: false}\nadvice: relay possible\n"
    )
    findings = evaluate(session, disabled)
    assert ids(findings) == ["smb-signing-disabled"]
    assert findings[0].kind == "weakness"
    assert findings[0].severity == "medium"


def test_closed_port_is_not_open(session: Session, tmp_path: Path) -> None:
    ingest(
        session,
        tmp_path,
        [
            HostRecord(ip="10.0.0.5", locator="/h1"),
            ServiceRecord(
                host=HostRef(ip="10.0.0.5"), port=445, proto="tcp", state="closed", locator="/s"
            ),
        ],
    )
    rules = rule(
        "id: x\ntitle: T\nscope: host\nwhen:\n  - host.has_open_port: 445\n  - host.lacks_fact: smb.signing\nadvice: a\n"
    )
    assert evaluate(session, rules) == []


def test_engagement_dc_without_bloodhound(session: Session, tmp_path: Path) -> None:
    ingest(
        session,
        tmp_path,
        [
            HostRecord(ip="10.0.0.10", locator="/h"),
            ServiceRecord(
                host=HostRef(ip="10.0.0.10"), port=88, proto="tcp", state="open", locator="/s1"
            ),
            ServiceRecord(
                host=HostRef(ip="10.0.0.10"), port=389, proto="tcp", state="open", locator="/s2"
            ),
        ],
    )
    rules = rule(
        "id: bloodhound-missing\ntitle: T\nscope: engagement\n"
        "when:\n  - engagement.has_host_with_open_ports: [88, 389]\n"
        "  - engagement.lacks_evidence_from: bloodhound-ce\n"
        "advice: collect bloodhound\n"
    )
    assert ids(evaluate(session, rules)) == ["bloodhound-missing"]


def test_engagement_lacks_evidence_satisfied_when_present(session: Session, tmp_path: Path) -> None:
    ingest(session, tmp_path, [HostRecord(ip="10.0.0.10", locator="/h")], raw=b"nmap-bytes")
    rules = rule(
        "id: no-nmap\ntitle: T\nscope: engagement\nwhen:\n  - engagement.lacks_evidence_from: nmap-xml\nadvice: a\n"
    )
    assert evaluate(session, rules) == []


def test_credential_untested_against_open_port(session: Session, tmp_path: Path) -> None:
    ingest(
        session,
        tmp_path,
        [
            HostRecord(ip="10.0.0.5", locator="/h1"),
            ServiceRecord(
                host=HostRef(ip="10.0.0.5"), port=445, proto="tcp", state="open", locator="/s1"
            ),
            HostRecord(ip="10.0.0.6", locator="/h2"),
            ServiceRecord(
                host=HostRef(ip="10.0.0.6"), port=445, proto="tcp", state="open", locator="/s2"
            ),
            AttemptRecord(
                tool="nxc",
                target="10.0.0.5",
                technique="smb-auth",
                result="success",
                host=HostRef(ip="10.0.0.5"),
                credential=CredentialRef(
                    username="j.doe", domain="corp.example", secret_type="password", secret="pw-one"
                ),
                locator="/a",
            ),
        ],
    )
    rules = rule(
        "id: creds-not-sprayed\ntitle: T\nscope: credential\n"
        "when:\n  - credential.has_secret:\n  - credential.untested_against_open_port: 445\n"
        "advice: spray {cred}\ncommand: nxc smb targets.txt -u {user} -p ...\n"
    )
    findings = evaluate(session, rules)
    assert ids(findings) == ["creds-not-sprayed"]
    assert "j.doe" in findings[0].entity_label


def test_credential_tested_everywhere_is_clear(session: Session, tmp_path: Path) -> None:
    ingest(
        session,
        tmp_path,
        [
            HostRecord(ip="10.0.0.5", locator="/h1"),
            ServiceRecord(
                host=HostRef(ip="10.0.0.5"), port=445, proto="tcp", state="open", locator="/s1"
            ),
            AttemptRecord(
                tool="nxc",
                target="10.0.0.5",
                technique="smb-auth",
                result="success",
                host=HostRef(ip="10.0.0.5"),
                credential=CredentialRef(
                    username="j.doe", domain="corp.example", secret_type="password", secret="pw-one"
                ),
                locator="/a",
            ),
        ],
    )
    rules = rule(
        "id: creds-not-sprayed\ntitle: T\nscope: credential\n"
        "when:\n  - credential.has_secret:\n  - credential.untested_against_open_port: 445\nadvice: a\n"
    )
    assert evaluate(session, rules) == []


def test_lockout_risk_window(session: Session, tmp_path: Path) -> None:
    base = datetime(2026, 12, 15, 10, 0, 0)
    attempts = [
        AttemptRecord(
            tool="nxc",
            target="10.0.0.5",
            technique="smb-auth",
            result="fail",
            host=HostRef(ip="10.0.0.5"),
            credential=CredentialRef(
                username="j.doe", domain="corp.example", secret_type="password", secret=f"guess{i}"
            ),
            timestamp=base + timedelta(minutes=i * 2),
            locator=f"/a{i}",
        )
        for i in range(5)
    ]
    ingest(session, tmp_path, [HostRecord(ip="10.0.0.5", locator="/h"), *attempts])
    rules = rule(
        "id: lockout-risk\ntitle: T\nscope: principal\nkind: weakness\nseverity: high\n"
        "when:\n  - principal.failed_logins_within: {count: 5, minutes: 15}\n"
        "advice: back off {principal}\n"
    )
    findings = evaluate(session, rules)
    assert ids(findings) == ["lockout-risk"]
    assert findings[0].entity_label.startswith("j.doe")


def test_lockout_risk_not_triggered_when_spread_out(session: Session, tmp_path: Path) -> None:
    base = datetime(2026, 12, 15, 10, 0, 0)
    attempts = [
        AttemptRecord(
            tool="nxc",
            target="10.0.0.5",
            technique="smb-auth",
            result="fail",
            host=HostRef(ip="10.0.0.5"),
            credential=CredentialRef(
                username="j.doe", domain="corp.example", secret_type="password", secret=f"guess{i}"
            ),
            timestamp=base + timedelta(minutes=i * 30),
            locator=f"/a{i}",
        )
        for i in range(5)
    ]
    ingest(session, tmp_path, [HostRecord(ip="10.0.0.5", locator="/h"), *attempts])
    rules = rule(
        "id: lockout-risk\ntitle: T\nscope: principal\nwhen:\n  - principal.failed_logins_within: {count: 5, minutes: 15}\nadvice: a\n"
    )
    assert evaluate(session, rules) == []


def test_findings_sorted_by_severity(session: Session, tmp_path: Path) -> None:
    ingest(
        session,
        tmp_path,
        [
            HostRecord(ip="10.0.0.5", locator="/h1"),
            ServiceRecord(
                host=HostRef(ip="10.0.0.5"), port=445, proto="tcp", state="open", locator="/s"
            ),
            FactRecord(entity=HostRef(ip="10.0.0.5"), key="smb.signing", value=False, locator="/f"),
        ],
    )
    rules = load_rules_from_text(
        "id: info-one\ntitle: T\nscope: host\nseverity: info\nwhen:\n  - host.has_open_port: 445\nadvice: a\n"
    ) + load_rules_from_text(
        "id: high-one\ntitle: T\nscope: host\nseverity: high\nkind: weakness\n"
        "when:\n  - host.fact_equals: {key: smb.signing, value: false}\nadvice: a\n"
    )
    findings = evaluate(session, rules)
    assert ids(findings) == ["high-one", "info-one"]


def test_command_values_are_shell_quoted(session: Session, tmp_path: Path) -> None:
    # A hostname with a shell metacharacter must be quoted, not interpolated raw.
    ingest(
        session,
        tmp_path,
        [
            HostRecord(
                ip=None,
                names=[HostName(name="a;rm -rf x.corp.example", kind="fqdn")],
                locator="/h",
            ),
        ],
    )
    # This engagement's scope has corp.example, so the name-only host is in scope.
    rules = rule(
        "id: x\ntitle: T\nscope: host\nwhen:\n  - host.lacks_fact: zzz\nadvice: a\ncommand: nxc smb {host}\n"
    )
    findings = evaluate(session, rules)
    assert len(findings) == 1
    assert findings[0].command == "nxc smb 'a;rm -rf x.corp.example'"
    assert findings[0].command_note is None


def test_command_with_control_char_value_is_omitted(session: Session, tmp_path: Path) -> None:
    from pentest_state.rules.matcher import _render_command

    command, note = _render_command("nxc smb {host}", {"host": "a\nb"})
    assert command is None
    assert "control characters" in note
