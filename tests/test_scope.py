import pytest

from pentest_state.services.scope import ScopeMatcher
from pentest_state.storage.registry import ScopeItem

SCOPE = [
    ScopeItem("cidr", "10.10.0.0/16"),
    ScopeItem("cidr", "192.0.2.5/32"),
    ScopeItem("domain", "*.corp.example"),
]


@pytest.fixture
def matcher() -> ScopeMatcher:
    return ScopeMatcher(SCOPE)


@pytest.mark.parametrize("ip", ["10.10.1.1", "10.10.255.254", "192.0.2.5"])
def test_ip_in_scope(matcher: ScopeMatcher, ip: str) -> None:
    assert matcher.ip_in_scope(ip)


@pytest.mark.parametrize("ip", ["10.11.0.1", "192.0.2.6", "8.8.8.8", "not-an-ip"])
def test_ip_out_of_scope(matcher: ScopeMatcher, ip: str) -> None:
    assert not matcher.ip_in_scope(ip)


@pytest.mark.parametrize("name", ["corp.example", "dc01.corp.example", "DC01.CORP.EXAMPLE."])
def test_name_in_scope(matcher: ScopeMatcher, name: str) -> None:
    assert matcher.name_in_scope(name)


@pytest.mark.parametrize("name", ["evilcorp.example", "corp.example.attacker.test", "dc01"])
def test_name_out_of_scope(matcher: ScopeMatcher, name: str) -> None:
    assert not matcher.name_in_scope(name)


def test_exact_domain_does_not_match_subdomain() -> None:
    # A plain domain is exact: corp.example.com does NOT match a.corp.example.com.
    matcher = ScopeMatcher([ScopeItem("domain", "corp.example.com")])
    assert matcher.name_in_scope("corp.example.com")
    assert not matcher.name_in_scope("a.corp.example.com")
    assert not matcher.name_in_scope("deep.a.corp.example.com")


def test_wildcard_domain_matches_apex_and_subdomains() -> None:
    # A wildcard opts into the subtree: the apex and any name under it.
    matcher = ScopeMatcher([ScopeItem("domain", "*.corp.example.com")])
    assert matcher.name_in_scope("corp.example.com")
    assert matcher.name_in_scope("a.corp.example.com")
    assert matcher.name_in_scope("deep.a.corp.example.com")
    # But not a different domain that merely ends in the same letters.
    assert not matcher.name_in_scope("evilcorp.example.com")


def test_empty_scope_allows_everything() -> None:
    matcher = ScopeMatcher([])
    assert matcher.is_empty
    assert matcher.ip_in_scope("203.0.113.9")
    assert matcher.name_in_scope("anything.test")


def test_host_in_scope_prefers_ip_then_names(matcher: ScopeMatcher) -> None:
    assert matcher.host_in_scope("10.10.0.9", [])
    assert not matcher.host_in_scope("203.0.113.9", ["dc01.corp.example"])
    assert matcher.host_in_scope(None, ["dc01.corp.example"])
    assert not matcher.host_in_scope(None, ["dc01.other.example"])
    assert not matcher.host_in_scope(None, [])
