"""Bounded, in-memory zip reading for uploaded archives (BloodHound collections).

Members are addressed by index and read into memory. Their names are returned as data
for the caller to match on, never used to build a path. Three limits apply: member
count, bytes per member and total uncompressed bytes. Declared sizes are checked first,
then enforced again while reading, because a zip header can lie.
"""

import io
import zipfile
from dataclasses import dataclass


class ArchiveLimitError(ValueError):
    pass


@dataclass(frozen=True)
class ZipLimits:
    max_members: int
    max_member_bytes: int
    max_total_bytes: int


@dataclass(frozen=True)
class ZipMember:
    index: int
    name: str
    data: bytes


def read_zip_members(raw: bytes, limits: ZipLimits) -> list[ZipMember]:
    try:
        archive = zipfile.ZipFile(io.BytesIO(raw))
    except zipfile.BadZipFile as exc:
        raise ArchiveLimitError("not a zip archive") from exc

    with archive:
        infos = [(i, info) for i, info in enumerate(archive.infolist()) if not info.is_dir()]
        if len(infos) > limits.max_members:
            raise ArchiveLimitError(
                f"archive has {len(infos)} members, limit is {limits.max_members}"
            )
        declared_total = 0
        for _, info in infos:
            if info.file_size > limits.max_member_bytes:
                raise ArchiveLimitError(
                    f"member {info.filename!r} declares {info.file_size} bytes, "
                    f"limit is {limits.max_member_bytes} per member"
                )
            declared_total += info.file_size
        if declared_total > limits.max_total_bytes:
            raise ArchiveLimitError(
                f"archive declares {declared_total} bytes in total, "
                f"limit is {limits.max_total_bytes}"
            )

        members: list[ZipMember] = []
        total = 0
        for index, info in infos:
            data = _read_bounded(archive, info, limits.max_member_bytes)
            total += len(data)
            if total > limits.max_total_bytes:
                raise ArchiveLimitError(
                    f"archive exceeds {limits.max_total_bytes} bytes in total while reading"
                )
            if data:
                members.append(ZipMember(index=index, name=info.filename, data=data))
        return members


def _read_bounded(archive: zipfile.ZipFile, info: zipfile.ZipInfo, cap: int) -> bytes:
    try:
        with archive.open(info) as fh:
            data = fh.read(cap + 1)
    except (zipfile.BadZipFile, EOFError, RuntimeError, NotImplementedError) as exc:
        raise ArchiveLimitError(f"member {info.filename!r} cannot be read: {exc}") from exc
    if len(data) > cap:
        raise ArchiveLimitError(
            f"member {info.filename!r} is larger than its declared size; limit is {cap} bytes"
        )
    return data
