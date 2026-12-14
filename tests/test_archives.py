"""Zip handling for BloodHound uploads: bounded by member count, member size and total size."""

import io
import zipfile

import pytest

from pentest_state.services.archives import ArchiveLimitError, ZipLimits, read_zip_members


def make_zip(members: dict[str, bytes]) -> bytes:
    buffer = io.BytesIO()
    with zipfile.ZipFile(buffer, "w", zipfile.ZIP_DEFLATED) as zf:
        for name, data in members.items():
            zf.writestr(name, data)
    return buffer.getvalue()


LIMITS = ZipLimits(max_members=3, max_member_bytes=100, max_total_bytes=200)


def test_reads_members_by_index_into_memory() -> None:
    raw = make_zip({"a.json": b"[1]", "sub/b.json": b"[2]"})
    members = read_zip_members(raw, LIMITS)
    assert [(m.index, m.name, m.data) for m in members] == [
        (0, "a.json", b"[1]"),
        (1, "sub/b.json", b"[2]"),
    ]


def test_member_names_are_never_used_as_paths(tmp_path) -> None:  # noqa: ANN001
    raw = make_zip({"../../escape.json": b"{}", "/abs.json": b"{}"})
    members = read_zip_members(raw, LIMITS)
    assert [m.name for m in members] == ["../../escape.json", "/abs.json"]
    assert not (tmp_path / "escape.json").exists()


def test_too_many_members() -> None:
    raw = make_zip({f"{i}.json": b"x" for i in range(4)})
    with pytest.raises(ArchiveLimitError, match="members"):
        read_zip_members(raw, LIMITS)


def test_member_too_large_by_header() -> None:
    raw = make_zip({"big.json": b"x" * 101})
    with pytest.raises(ArchiveLimitError, match="member"):
        read_zip_members(raw, LIMITS)


def test_total_too_large() -> None:
    raw = make_zip({"a.json": b"x" * 90, "b.json": b"x" * 90, "c.json": b"x" * 90})
    with pytest.raises(ArchiveLimitError, match="total"):
        read_zip_members(raw, LIMITS)


def test_lying_header_is_caught_while_reading() -> None:
    raw = bytearray(make_zip({"a.json": b"y" * 150}))
    # Rewrite the declared uncompressed size in both the local header and the central directory.
    for marker in (b"PK\x03\x04", b"PK\x01\x02"):
        at = raw.find(marker)
        offset = at + (22 if marker == b"PK\x03\x04" else 24)
        raw[offset : offset + 4] = (10).to_bytes(4, "little")
    with pytest.raises(ArchiveLimitError):
        read_zip_members(bytes(raw), LIMITS)


def test_not_a_zip() -> None:
    with pytest.raises(ArchiveLimitError, match="zip"):
        read_zip_members(b"this is not a zip", LIMITS)


def test_directories_and_empty_members_are_skipped() -> None:
    buffer = io.BytesIO()
    with zipfile.ZipFile(buffer, "w") as zf:
        zf.writestr("dir/", b"")
        zf.writestr("dir/x.json", b"[]")
    members = read_zip_members(buffer.getvalue(), LIMITS)
    assert [m.name for m in members] == ["dir/x.json"]
