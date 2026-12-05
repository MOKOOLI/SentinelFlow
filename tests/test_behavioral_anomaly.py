from datetime import datetime, timedelta, timezone

import pytest

from sentinelflow.behavioral_anomaly import detect_behavioral_anomalies
from sentinelflow.threat_detection import DetectionEvent


NOW = datetime(2026, 12, 5, 12, 0, tzinfo=timezone.utc)


def event(hours_ago, actor="actor-opaque", kind="resource_access_denied"):
    return DetectionEvent(
        occurred_at=NOW - timedelta(hours=hours_ago),
        event_type=kind,
        actor_ref=actor,
        details={},
    )


def baseline(actor="actor-opaque"):
    rows = []
    # Two events in each of the six preceding 24-hour windows.
    for window in range(1, 7):
        rows.extend([
            event(window * 24 + 2, actor, "member_invited"),
            event(window * 24 + 4, actor, "resource_access_denied"),
        ])
    return rows


def test_detects_actor_surge_against_own_six_window_baseline():
    rows = baseline()
    rows.extend(event(hour, kind="resource_access_denied") for hour in range(1, 10))
    result = detect_behavioral_anomalies(rows, now=NOW)
    assert result.sample_limited is False
    assert result.actors_evaluated == 1
    assert len(result.findings) == 1
    finding = result.findings[0]
    assert finding.rule_id == "ACTOR_ACTIVITY_SURGE"
    assert finding.severity == "medium"
    assert finding.current_event_count == 9
    assert finding.baseline_daily_average == 2.0
    assert finding.surge_multiplier == 4.5
    assert "six-window baseline" in finding.explanation


def test_severe_surge_gets_high_severity():
    rows = baseline()
    rows.extend(event(hour) for hour in range(1, 17))
    result = detect_behavioral_anomalies(rows, now=NOW)
    assert result.findings[0].severity == "high"
    assert result.findings[0].score == 80


def test_sparse_or_new_actor_baseline_does_not_trigger():
    rows = [
        event(25), event(26), event(49), event(50),
        event(1), event(2), event(3), event(4), event(5), event(6),
    ]
    result = detect_behavioral_anomalies(rows, now=NOW)
    assert result.findings == ()
    assert result.actors_without_baseline == 1


def test_actors_are_compared_independently():
    rows = baseline("actor-a")
    rows.extend(event(hour, "actor-a") for hour in range(1, 10))
    rows.extend(event(hour, "actor-b") for hour in range(1, 10))
    result = detect_behavioral_anomalies(rows, now=NOW)
    assert len(result.findings) == 1
    assert result.findings[0].actor_ref == "actor-a"


def test_full_query_sample_suppresses_findings():
    rows = baseline()
    rows.extend(event(hour) for hour in range(1, 10))
    result = detect_behavioral_anomalies(rows, now=NOW, sample_limit=len(rows))
    assert result.sample_limited is True
    assert result.findings == ()
    assert result.actors_evaluated == 0


def test_future_and_naive_events_are_ignored():
    rows = baseline()
    rows.extend(event(hour) for hour in range(1, 10))
    rows.append(DetectionEvent(NOW + timedelta(hours=1), "x", "actor-opaque", {}))
    rows.append(DetectionEvent(datetime(2026, 12, 5, 11), "x", "actor-opaque", {}))
    result = detect_behavioral_anomalies(rows, now=NOW)
    assert len(result.findings) == 1
    assert result.scanned_events == len(rows)


@pytest.mark.parametrize("kwargs", [
    {"sample_limit": 0},
    {"sample_limit": 5001},
])
def test_rejects_invalid_sample_limit(kwargs):
    with pytest.raises(ValueError):
        detect_behavioral_anomalies([], now=NOW, **kwargs)


def test_rejects_naive_reference_time():
    with pytest.raises(ValueError):
        detect_behavioral_anomalies([], now=datetime(2026, 12, 5))
