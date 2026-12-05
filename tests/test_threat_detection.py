from datetime import datetime, timedelta, timezone
from unittest.mock import Mock

import pytest

from sentinelflow.tenant_context import TenantContextError
from sentinelflow.threat_detection import (
    DetectionEvent, evaluate_threats, load_detection_events,
)


NOW = datetime(2026, 12, 5, 12, 0, tzinfo=timezone.utc)


def event(minutes_ago, kind, actor="actor-a", **details):
    return DetectionEvent(NOW - timedelta(minutes=minutes_ago), kind, actor, details)


def test_five_access_denials_in_fifteen_minutes_create_high_finding():
    events = tuple(event(i, "resource_access_denied") for i in range(5))
    result = evaluate_threats(events, now=NOW)
    assert result.high_count == 1
    finding = result.findings[0]
    assert finding.rule_id == "AUTHZ_DENIAL_BURST"
    assert finding.score == 85
    assert finding.event_count == 5
    assert "15 minutes" in finding.explanation


def test_membership_change_burst_is_medium():
    events = (
        event(40, "member_role_changed"),
        event(25, "member_suspended"),
        event(10, "member_reactivated"),
    )
    result = evaluate_threats(events, now=NOW)
    assert any(item.rule_id == "MEMBERSHIP_CHANGE_BURST" for item in result.findings)
    assert result.medium_count == 1


def test_elevated_role_grant_and_ownership_transfer_are_high():
    events = (
        event(4, "member_role_changed", to_role="admin"),
        event(2, "owner_transferred"),
    )
    result = evaluate_threats(events, now=NOW)
    assert {item.rule_id for item in result.findings} == {"ADMIN_ROLE_GRANT", "OWNERSHIP_TRANSFER"}
    assert result.high_count == 2


def test_invitation_burst_is_detected():
    events = tuple(event(55 - i * 5, "member_invited") for i in range(8))
    result = evaluate_threats(events, now=NOW)
    assert any(item.rule_id == "INVITATION_BURST" for item in result.findings)


def test_events_from_different_actors_are_not_combined():
    events = tuple(event(i, "resource_access_denied", actor=f"actor-{i}") for i in range(5))
    assert evaluate_threats(events, now=NOW).findings == ()


def test_loader_requires_context_and_tenant_scope():
    conn = Mock()
    conn.execute.return_value.fetchone.return_value = (None, None)
    with pytest.raises(TenantContextError):
        load_detection_events(conn)
    assert conn.execute.call_count == 1


def test_loader_uses_tenant_filter_and_bounded_parameters():
    conn = Mock()
    row = (NOW, "resource_access_denied", "raw-user-id", {"token": "never-expose"})
    conn.execute.side_effect = [
        Mock(fetchone=Mock(return_value=("auditor", "tenant-id"))),
        Mock(fetchall=Mock(return_value=[row])),
    ]
    loaded = load_detection_events(conn, hours=72)
    assert len(loaded) == 1
    assert loaded[0].actor_ref != "raw-user-id"
    assert loaded[0].details == {}
    sql, params = conn.execute.call_args_list[1].args
    assert "current_setting('app.tenant_id', true)::uuid" in sql
    assert params == (72, 5000)


@pytest.mark.parametrize("kwargs", [
    {"hours": 0}, {"hours": 48}, {"limit": 0}, {"limit": 5001},
])
def test_loader_rejects_unbounded_parameters(kwargs):
    conn = Mock()
    conn.execute.return_value.fetchone.return_value = ("owner", "tenant-id")
    with pytest.raises(ValueError):
        load_detection_events(conn, **kwargs)
    assert conn.execute.call_count == 0


def test_naive_reference_time_is_rejected():
    with pytest.raises(ValueError):
        evaluate_threats((), now=datetime(2026, 12, 5))


def test_loader_counts_events_without_actor_for_sample_coverage_but_does_not_expose_identity():
    conn = Mock()
    row = (NOW, "resource_access_denied", None, {"token": "private"})
    conn.execute.side_effect = [
        Mock(fetchone=Mock(return_value=("auditor", "tenant-id"))),
        Mock(fetchall=Mock(return_value=[row])),
    ]
    loaded = load_detection_events(conn, hours=72)
    assert len(loaded) == 1
    assert loaded[0].actor_ref is None
    assert loaded[0].details == {}
    assert evaluate_threats(loaded, now=NOW).findings == ()
