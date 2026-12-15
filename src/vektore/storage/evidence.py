"""Content-addressed storage for raw uploaded files."""

import hashlib
import os
import re
import secrets
from pathlib import Path

from sqlalchemy import select
from sqlalchemy.orm import Session

from vektore.storage.models import Evidence

HEX64_RE = re.compile(r"^[0-9a-f]{64}$")
MAX_FILENAME_LEN = 255


class InvalidDigestError(ValueError):
    pass


class EvidenceStore:
    """Files live at <engagement dir>/evidence/<sha256>. Filenames never touch the path."""

    def __init__(self, root: Path) -> None:
        self.root = Path(root)
        self.evidence_dir = self.root / "evidence"

    def path_for(self, sha256: str) -> Path:
        if not HEX64_RE.fullmatch(sha256):
            raise InvalidDigestError("sha256 must be 64 lowercase hex characters")
        return self.evidence_dir / sha256

    def save(
        self,
        session: Session,
        raw: bytes,
        original_filename: str,
        content_type: str | None,
        parser_name: str | None = None,
    ) -> Evidence:
        """Store bytes and return the Evidence row. Identical content reuses the existing row."""
        digest = hashlib.sha256(raw).hexdigest()
        existing = session.scalar(select(Evidence).where(Evidence.sha256 == digest))
        if existing is not None:
            return existing
        self._write_once(self.path_for(digest), raw)
        row = Evidence(
            sha256=digest,
            original_filename=original_filename[:MAX_FILENAME_LEN],
            size=len(raw),
            content_type=content_type,
            parser_name=parser_name,
        )
        session.add(row)
        session.flush()
        return row

    def read(self, sha256: str) -> bytes:
        return self.path_for(sha256).read_bytes()

    def _write_once(self, path: Path, raw: bytes) -> None:
        if path.exists():
            return
        self.evidence_dir.mkdir(parents=True, exist_ok=True)
        tmp = path.with_name(f".{path.name}.{secrets.token_hex(4)}.tmp")
        tmp.write_bytes(raw)
        os.replace(tmp, path)
