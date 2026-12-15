"""Rank attack paths from the entry point to high-value targets.

A weighted shortest-path search (Dijkstra) over the attack graph finds, for each target
(domain controllers, admin-access hosts, and hosts with a confirmed CVE), the cheapest way
there from ``entry``. A small per-hop penalty breaks weight ties toward shorter paths.
Results are ranked fewest hops, then lowest weight, then most confirmed edges, then by target
value (DC > admin > CVE).
"""

from __future__ import annotations

import heapq
from dataclasses import dataclass, field

from sqlalchemy.orm import Session

from vektore.paths.graph import ENTRY, AttackGraph, Edge, build_attack_graph

HOP_PENALTY = 0.1
_TARGET_RANK = {"dc": 0, "admin": 1, "cve": 2}


@dataclass
class PathResult:
    target_label: str
    target_kind: str
    length: int
    weight: float
    reaches_dc: bool
    reaches_admin: bool
    kind: str = "impact"
    steps: list[dict] = field(default_factory=list)


def _dijkstra(
    graph: AttackGraph, *, lateral_only: bool
) -> dict[str, tuple[float, int, Edge | None]]:
    """Return node -> (real_weight, hops, predecessor_edge) for every reachable node."""
    best: dict[str, tuple[float, int, Edge | None]] = {ENTRY: (0.0, 0, None)}
    # Priority holds the search cost (weight + hop penalty); best stores the real weight.
    heap: list[tuple[float, float, int, str]] = [(0.0, 0.0, 0, ENTRY)]
    while heap:
        cost, weight, hops, node = heapq.heappop(heap)
        if cost > best[node][0] + HOP_PENALTY * best[node][1] + 1e-9:
            continue
        for edge in graph.adjacency.get(node, ()):
            if lateral_only and edge.edge_type == "exploit_cve":
                continue
            new_weight = weight + edge.weight
            new_hops = hops + 1
            new_cost = new_weight + HOP_PENALTY * new_hops
            prev = best.get(edge.dst)
            prev_cost = None if prev is None else prev[0] + HOP_PENALTY * prev[1]
            if prev_cost is None or new_cost < prev_cost - 1e-9:
                best[edge.dst] = (new_weight, new_hops, edge)
                heapq.heappush(heap, (new_cost, new_weight, new_hops, edge.dst))
    return best


def _reconstruct(graph: AttackGraph, best: dict, target: str) -> list[Edge]:
    edges: list[Edge] = []
    node = target
    while True:
        entry = best.get(node)
        if entry is None or entry[2] is None:
            break
        edge = entry[2]
        edges.append(edge)
        node = edge.src
    edges.reverse()
    return edges


def _target_kind(graph: AttackGraph, node: str) -> str:
    if node in graph.dc_hosts:
        return "dc"
    if node in graph.admin_hosts:
        return "admin"
    return "cve"


def _step(graph: AttackGraph, edge: Edge) -> dict:
    return {
        "from_node": edge.src,
        "from_label": graph.labels.get(edge.src, edge.src),
        "edge_type": edge.edge_type,
        "to_node": edge.dst,
        "to_label": graph.labels.get(edge.dst, edge.dst),
        "confidence": edge.confidence,
    }


def compute_paths(session: Session, *, lateral_only: bool = False) -> list[PathResult]:
    graph = build_attack_graph(session)
    best = _dijkstra(graph, lateral_only=lateral_only)

    targets = graph.dc_hosts | graph.admin_hosts | graph.cve_hosts
    results: list[PathResult] = []
    for target in targets:
        if target not in best or best[target][2] is None:
            continue
        edges = _reconstruct(graph, best, target)
        if not edges:
            continue
        nodes = {ENTRY, *(e.dst for e in edges)}
        steps = [_step(graph, e) for e in edges]
        results.append(
            PathResult(
                target_label=graph.labels.get(target, target),
                target_kind=_target_kind(graph, target),
                length=len(edges),
                weight=round(best[target][0], 3),
                reaches_dc=bool(nodes & graph.dc_hosts),
                reaches_admin=bool(nodes & graph.admin_hosts),
                kind="lateral" if lateral_only else "impact",
                steps=steps,
            )
        )

    results.sort(
        key=lambda p: (
            p.length,
            p.weight,
            -sum(1 for s in p.steps if s["confidence"] == "confirmed"),
            _TARGET_RANK.get(p.target_kind, 3),
        )
    )
    return results
