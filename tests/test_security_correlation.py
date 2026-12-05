from datetime import datetime, timedelta, timezone

import pytest

from sentinelflow.security_correlation import correlate_security_events
from sentinelflow.threat_detection import DetectionEvent


NOW = datetime(2026, 12, 5, 12, 0, tzinfo=timezone.utc)


def event(minutes_ago, kind, actor="actor-opaque"):
    return DetectionEvent(NOW - timedelta(minutes=minutes_ago), kind, actor, {})


def test_correlates_denial_burst_with_privilege_change_as_high():
    rows = [event(i, "resource_access_denied") for i in range(5)]
    rows.append(event(30, "member_role_changed"))
    result = correlate_security_events(rows, now=NOW)
    assert result.sample_limited is False
    assert result.actors_reviewed == 1
    assert len(result.incidents) == 1
    incident = result.incidents[0]
    assert incident.severity == "high"
    assert incident.score == 90
    assert set(incident.signal_families) == {
        "access_denial_burst", "privilege_or_membership_change"
    }
    assert incident.event_count == 6
    assert "does not prove malicious intent" in incident.explanation


def test_correlates_invitation_burst_with_membership_change_as_medium():
    rows = [event(55 - i * 5, "member_invited") for i in range(8)]
    rows.append(event(4, "member_suspended"))
    result = correlate_security_events(rows, now=NOW)
    assert len(result.incidents) == 1
    assert result.incidents[0].severity == "medium"
    assert "invitation_burst" in result.incidents[0].signal_families


def test_owner_transfer_with_another_signal_is_high():
    rows = [event(2, "owner_transferred"), event(5, "member_invited")]
    rows.extend(event(10 + i, "member_invited") for i in range(7))
    result = correlate_security_events(rows, now=NOW)
    assert len(result.incidents) == 1
    assert result.incidents[0].severity == "high"


def test_single_signal_family_does_not_create_correlated_incident():
    rows = [event(i, "resource_access_denied") for i in range(5)]
    assert correlate_security_events(rows, now=NOW).incidents == ()


def test_events_from_different_actors_are_never_combined():
    rows = [event(i, "resource_access_denied", f"actor-{i}") for i in range(5)]
    rows.append(event(3, "member_role_changed", "other-actor"))
    assert correlate_security_events(rows, now=NOW).incidents == ()


def test_events_outside_24h_and_future_events_are_ignored():
    rows = [event(i, "resource_access_denied") for i in range(5)]
    rows.append(event(30, "member_role_changed"))
    rows.append(DetectionEvent(NOW + timedelta(minutes=2), "member_role_changed", "actor-opaque", {}))
    rows.append(DetectionEvent(NOW - timedelta(hours=25), "member_role_changed", "actor-opaque", {}))
    assert correlate_security_events(rows, now=NOW).incidents == ()


def test_actorless_events_are_not_correlated():
    rows = [event(i, "resource_access_denied") for i in range(5)]
    rows.append(DetectionEvent(NOW, "member_role_changed", None, {}))
    assert correlate_security_events(rows, now=NOW).incidents == ()


def test_full_sample_suppresses_correlations():
    rows = [event(i, "resource_access_denied") for i in range(5)]
    rows.append(event(3, "member_role_changed"))
    result = correlate_security_events(rows, now=NOW, sample_limit=len(rows))
    assert result.sample_limited is True
    assert result.incidents == ()


@pytest.mark.parametrize("kwargs", [
    {"sample_limit": 0},
    {"sample_limit": 5001},
])
def test_rejects_invalid_sample_limit(kwargs):
    with pytest.raises(ValueError):
        correlate_security_events([], now=NOW, **kwargs)


def test_rejects_naive_reference_time():
    with pytest.raises(ValueError):
        correlate_security_events([], now=datetime(2026, 12, 5))
