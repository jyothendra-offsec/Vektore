"""Settings: the data directory is read from either env-var spelling."""

from pathlib import Path

import pytest

from pentest_state.config import Settings


def test_data_dir_defaults_to_data() -> None:
    assert Settings().data_dir == Path("data")


def test_data_dir_from_prefixed_name(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("PENTEST_STATE_DATA_DIR", "/srv/one")
    assert Settings().data_dir == Path("/srv/one")


def test_data_dir_from_short_name(monkeypatch: pytest.MonkeyPatch) -> None:
    # The Dockerfile, compose, README and demo all use PENTEST_STATE_DATA.
    monkeypatch.setenv("PENTEST_STATE_DATA", "/srv/two")
    assert Settings().data_dir == Path("/srv/two")


def test_data_dir_prefers_prefixed_name(monkeypatch: pytest.MonkeyPatch) -> None:
    # When both are set, the prefix-derived name wins (first in AliasChoices).
    monkeypatch.setenv("PENTEST_STATE_DATA_DIR", "/srv/win")
    monkeypatch.setenv("PENTEST_STATE_DATA", "/srv/lose")
    assert Settings().data_dir == Path("/srv/win")
