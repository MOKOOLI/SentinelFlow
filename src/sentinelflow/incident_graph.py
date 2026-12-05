"""Build a privacy-minimized graph projection from tenant audit events."""
from __future__ import annotations

import hashlib
from collections import Counter, defaultdict
from dataclasses import dataclass
from datetime import datetime, timedelta, timezone
from typing import Iterable

from sentinelflow.security_correlation import CorrelatedIncident
from sentinelflow.threat_detection import DetectionEvent

WINDOW = timedelta(hours=24)
MAX_GRAPH_ACTORS = 60

_EVENT_LABELS = {
    "resource_access_denied": "Access denied",
    "member_invited": "Invitation created",
    "member_role_changed": "Role changed",
    "member_suspended": "Member suspended",
    "member_reactivated": "Member reactivated",
    "owner_transferred": "Ownership transferred",
}
_SIGNAL_FAMILY = {
    "resource_access_denied": "Access control",
    "member_invited": "Invitations",
    "member_role_changed": "Privilege changes",
    "member_suspended": "Membership changes",
    "member_reactivated": "Membership changes",
    "owner_transferred": "Ownership changes",
}


@dataclass(frozen=True, slots=True)
class GraphNode:
    node_id: str
    node_type: str
    label: str
    severity: str
    event_count: int
    detail: str


@dataclass(frozen=True, slots=True)
class GraphEdge:
    source: str
    target: str
    weight: int
    label: str


@dataclass(frozen=True, slots=True)
class IncidentGraph:
    nodes: tuple[GraphNode, ...]
    edges: tuple[GraphEdge, ...]
    actors_included: int
    events_included: int
    truncated: bool
    generated_at: datetime


def _digest(value: str) -> str:
    return hashlib.sha256(value.encode("utf-8")).hexdigest()[:16]


def build_incident_graph(
    events: Iterable[DetectionEvent],
    incidents: Iterable[CorrelatedIncident] = (),
    *,
    now: datetime | None = None,
    max_actors: int = MAX_GRAPH_ACTORS,
) -> IncidentGraph:
    """Create an actor → event-family → incident graph without raw identities.

    Only allowlisted event types, pseudonymous actor references and the latest
    rolling 24-hour period are included. Unknown event types are omitted.
    """
    if isinstance(max_actors, bool) or not 1 <= max_actors <= MAX_GRAPH_ACTORS:
        raise ValueError("Graph actor limit must be between 1 and 60.")
    reference = now or datetime.now(timezone.utc)
    if reference.tzinfo is None:
        raise ValueError("Graph reference time must be timezone-aware.")
    reference = reference.astimezone(timezone.utc)
    start = reference - WINDOW

    grouped: dict[str, Counter[str]] = defaultdict(Counter)
    latest: dict[str, datetime] = {}
    total = 0
    for event in events:
        if not event.actor_ref or event.actor_ref.strip() == "":
            continue
        if event.occurred_at.tzinfo is None or event.event_type not in _EVENT_LABELS:
            continue
        occurred = event.occurred_at.astimezone(timezone.utc)
        if not start <= occurred <= reference:
            continue
        grouped[event.actor_ref][event.event_type] += 1
        latest[event.actor_ref] = max(latest.get(event.actor_ref, occurred), occurred)
        total += 1

    ranked_actors = sorted(
        grouped,
        key=lambda actor: (sum(grouped[actor].values()), latest[actor]),
        reverse=True,
    )
    selected = ranked_actors[:max_actors]
    truncated = len(ranked_actors) > max_actors
    selected_set = set(selected)

    nodes: list[GraphNode] = []
    edges: list[GraphEdge] = []
    signal_counts: Counter[str] = Counter()
    for actor in selected:
        actor_node = f"actor:{_digest(actor)}"
        actor_count = sum(grouped[actor].values())
        nodes.append(GraphNode(
            actor_node, "actor", f"Actor {actor}", "neutral", actor_count,
            f"{actor_count} allowlisted audit events in the last 24 hours; latest {latest[actor].isoformat()}",
        ))
        for event_type, count in grouped[actor].items():
            family = _SIGNAL_FAMILY[event_type]
            signal_id = f"signal:{_digest(family)}"
            signal_counts[family] += count
            edges.append(GraphEdge(actor_node, signal_id, count, str(count)))
    for family, count in signal_counts.items():
        nodes.append(GraphNode(
            f"signal:{_digest(family)}", "signal", family, "neutral", count,
            f"{count} recorded events across included actors",
        ))

    included_incidents = [
        incident for incident in incidents if incident.actor_ref in selected_set
    ]
    for incident in included_incidents:
        incident_id = f"incident:{_digest(incident.finding_key)}"
        actor_id = f"actor:{_digest(incident.actor_ref)}"
        nodes.append(GraphNode(
            incident_id, "incident", f"{incident.severity.title()} correlated incident",
            incident.severity, incident.event_count, incident.explanation,
        ))
        edges.append(GraphEdge(actor_id, incident_id, 1, "correlated"))
        family_labels = {
            "access_denial_burst": "Access control",
            "invitation_burst": "Invitations",
            "privilege_or_membership_change": "Privilege changes",
        }
        for family in incident.signal_families:
            label = family_labels.get(family)
            if label is None:
                continue
            signal_id = f"signal:{_digest(label)}"
            if any(node.node_id == signal_id for node in nodes):
                edges.append(GraphEdge(incident_id, signal_id, 1, "evidence"))

    return IncidentGraph(
        nodes=tuple(nodes),
        edges=tuple(edges),
        actors_included=len(selected),
        events_included=sum(sum(grouped[actor].values()) for actor in selected),
        truncated=truncated,
        generated_at=reference,
    )
