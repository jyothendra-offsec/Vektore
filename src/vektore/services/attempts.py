"""Record an attempt entered by hand. Manual attempts never carry a secret."""

from sqlalchemy import select
from sqlalchemy.orm import Session

from vektore.storage.models import Attempt, AttemptResult, AttemptSource, Host


def record_manual_attempt(
    session: Session,
    *,
    tool: str,
    target: str,
    technique: str,
    result: AttemptResult,
    username: str | None = None,
    domain: str | None = None,
    host_ip: str | None = None,
    note: str | None = None,
) -> Attempt:
    host = None
    if host_ip:
        host = session.scalar(select(Host).where(Host.ip == host_ip))
    attempt = Attempt(
        tool=tool,
        target=target,
        technique=technique,
        result=result,
        source=AttemptSource.USER,
        username=username,
        domain_name=domain,
        host_id=host.id if host else None,
        note=note,
    )
    session.add(attempt)
    session.flush()
    return attempt
