from datetime import datetime, timedelta, timezone

import pytest

from sentinelflow.incident_graph import build_incident_graph
from sentinelflow.security_correlation import CorrelatedIncident
from sentinelflow.threat_detection import DetectionEvent


NOW = datetime(2026, 12, 5, 12, 0, tzinfo=timezone.utc)


def event(minutes_ago, kind, actor="actor-pseudo-a"):
    return DetectionEvent(NOW - timedelta(minutes=minutes_ago), kind, actor, {})


def incident(actor="actor-pseudo-a"):
    return CorrelatedIncident(
        finding_key="CORRELATED_SECURITY_ACTIVITY:actor-pseudo-a:20261205",
        rule_id="CORRELATED_SECURITY_ACTIVITY",
        title="Correlated security activity",
        severity="high",
        score=90,
        actor_ref=actor,
        detected_at=NOW,
        event_count=6,
        explanation="Correlated access and privilege signals.",
        recommended_action="Review the event sequence.",
        signal_families=("access_denial_burst", "privilege_or_membership_change"),
        signal_counts=(("access_denial_burst", 5), ("privilege_or_membership_change", 1)),
    )


def test_builds_actor_signal_incident_graph_with_safe_refs():
    rows = [event(i, "resource_access_denied") for i in range(5)]
    rows.append(event(20, "member_role_changed"))
    graph = build_incident_graph(rows, [incident()], now=NOW)
    assert graph.actors_included == 1
    assert graph.events_included == 6
    assert {node.node_type for node in graph.nodes} == {"actor", "signal", "incident"}
    actor = next(node for node in graph.nodes if node.node_type == "actor")
    assert actor.label == "Actor actor-pseudo-a"
    assert any(node.label == "Access control" for node in graph.nodes)
    assert any(node.label == "Privilege changes" for node in graph.nodes)
    assert any(edge.label == "correlated" for edge in graph.edges)
    assert any(edge.label == "evidence" for edge in graph.edges)


def test_graph_omits_actorless_unknown_old_and_future_events():
    rows = [
        event(1, "resource_access_denied"),
        DetectionEvent(NOW, "unrecognized_event", "actor-pseudo-b", {}),
        DetectionEvent(NOW, "member_invited", None, {}),
        DetectionEvent(NOW - timedelta(hours=25), "member_invited", "actor-pseudo-c", {}),
        DetectionEvent(NOW + timedelta(minutes=1), "member_invited", "actor-pseudo-d", {}),
    ]
    graph = build_incident_graph(rows, now=NOW)
    assert graph.actors_included == 1
    assert graph.events_included == 1
    assert all(node.label != "Invitation created" for node in graph.nodes)


def test_graph_caps_actor_count_and_marks_truncation():
    rows = [event(i, "resource_access_denied", f"actor-{i:02d}") for i in range(61)]
    graph = build_incident_graph(rows, now=NOW, max_actors=60)
    assert graph.actors_included == 60
    assert graph.truncated is True


@pytest.mark.parametrize("max_actors", [0, 61])
def test_graph_rejects_invalid_actor_limit(max_actors):
    with pytest.raises(ValueError):
        build_incident_graph([], now=NOW, max_actors=max_actors)


def test_graph_rejects_naive_reference_time():
    with pytest.raises(ValueError):
        build_incident_graph([], now=datetime(2026, 12, 5))
