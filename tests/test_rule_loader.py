"""The rule loader validates YAML against a fixed schema and a fixed predicate set."""

import pytest

from pentest_state.rules.loader import RuleError, load_builtin_rules, load_rules_from_text


def test_builtin_rules_load_and_are_well_formed() -> None:
    rules = load_builtin_rules()
    assert 10 <= len(rules) <= 15
    ids = [r.id for r in rules]
    assert len(ids) == len(set(ids)), "rule ids must be unique"
    for rule in rules:
        assert rule.advice
        assert rule.when
        assert rule.kind in ("coverage", "weakness")


def test_a_minimal_rule_loads() -> None:
    (rule,) = load_rules_from_text(
        """
        id: smb-signing-unchecked
        title: SMB signing status unknown
        scope: host
        when:
          - host.has_open_port: 445
          - host.lacks_fact: smb.signing
        advice: SMB signing status is unknown for this host.
        command: nxc smb {host} --gen-relay-list relay.txt
        """
    )
    assert rule.id == "smb-signing-unchecked"
    assert rule.scope == "host"
    assert rule.kind == "coverage"
    assert len(rule.when) == 2


def test_unknown_predicate_is_rejected() -> None:
    with pytest.raises(RuleError, match="unknown predicate"):
        load_rules_from_text(
            "id: x\ntitle: X\nscope: host\nadvice: a\nwhen:\n  - host.teleports: 445\n"
        )


def test_predicate_from_wrong_scope_is_rejected() -> None:
    with pytest.raises(RuleError, match="scope"):
        load_rules_from_text(
            "id: x\ntitle: X\nscope: host\nadvice: a\nwhen:\n  - credential.has_secret:\n"
        )


def test_bad_predicate_argument_is_rejected() -> None:
    with pytest.raises(RuleError, match="argument"):
        load_rules_from_text(
            "id: x\ntitle: X\nscope: host\nadvice: a\nwhen:\n  - host.has_open_port: not-a-port\n"
        )


def test_bad_id_is_rejected() -> None:
    with pytest.raises(RuleError):
        load_rules_from_text(
            "id: Not An Id\ntitle: X\nscope: host\nadvice: a\nwhen:\n  - host.has_open_port: 1\n"
        )


def test_when_entry_must_be_single_key() -> None:
    with pytest.raises(RuleError):
        load_rules_from_text(
            "id: x\ntitle: X\nscope: host\nadvice: a\nwhen:\n  - {host.has_open_port: 1, host.lacks_fact: y}\n"
        )
