"""Compute and store attack paths, recomputed on each upload like chains and candidates."""

from __future__ import annotations

from sqlalchemy import select
from sqlalchemy.orm import Session

from vektore.paths.compute import PathResult, compute_paths
from vektore.storage.models import AttackPath


def store_paths(session: Session, paths: list[PathResult]) -> int:
    session.query(AttackPath).delete()
    session.flush()
    for p in paths:
        session.add(
            AttackPath(
                target_label=p.target_label,
                target_kind=p.target_kind,
                length=p.length,
                weight=p.weight,
                reaches_dc=p.reaches_dc,
                reaches_admin=p.reaches_admin,
                kind=p.kind,
                steps=p.steps,
            )
        )
    return len(paths)


def refresh_paths(session: Session) -> int:
    """Recompute and replace all stored attack paths. No external data needed.

    Both impact paths (any route to a target) and lateral-movement paths (credential pivots
    only, no CVE exploitation) are stored; the ``kind`` column distinguishes them.
    """
    impact = compute_paths(session, lateral_only=False)
    lateral = compute_paths(session, lateral_only=True)
    # Keep lateral paths that add a route not already shown by an impact path to the same target.
    impact_targets = {(p.target_label, tuple(s["to_node"] for s in p.steps)) for p in impact}
    extra = [
        p
        for p in lateral
        if (p.target_label, tuple(s["to_node"] for s in p.steps)) not in impact_targets
    ]
    return store_paths(session, impact + extra)


def ordered_paths(session: Session) -> list[AttackPath]:
    """Stored paths, best first (fewest hops, then lowest weight)."""
    rows = list(session.scalars(select(AttackPath)))
    return sorted(rows, key=lambda p: (p.length, p.weight, p.id))
