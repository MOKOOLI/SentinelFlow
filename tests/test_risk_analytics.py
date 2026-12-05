from datetime import datetime, timedelta, timezone

import pytest

from sentinelflow.risk_analytics import analyze_risk_trends
from sentinelflow.risk_cases import RiskCase
from sentinelflow.tenant_audit import AuditEvent


NOW = datetime(2026, 12, 5, 12, 0, tzinfo=timezone.utc)


def make_event(days_ago, kind="resource_access_denied", index=0):
    return AuditEvent(
        occurred_at=NOW - timedelta(days=days_ago, minutes=index),
        event_type=kind,
        actor_ref="opaque-actor",
        target_type="membership",
        target_ref="opaque-target",
        details={},
    )


def make_case(case_id, severity, status="open"):
    return RiskCase(
        id=case_id, finding_key=f"finding-{case_id}", rule_id="RULE",
        title="Not used in analytics", severity=severity, risk_score=70,
        actor_ref="opaque-actor", explanation="Not used",
        recommended_action="Not used", status=status, assigned_to=None,
        detected_at=NOW - timedelta(days=2), updated_at=NOW,
    )


def test_trend_analysis_detects_increasing_sensitive_activity():
    events = []
    # Recent half has repeated sensitive activity on multiple distinct days.
    for day in range(1, 11):
        events.extend([
            make_event(day, "resource_access_denied"),
            make_event(day, "member_role_changed", index=1),
        ])
    result = analyze_risk_trends(
        events, [make_case("h", "high"), make_case("done", "high", "resolved")],
        window_days=30, generated_at=NOW,
    )
    assert result.direction == "increasing"
    assert result.sensitive_events == 20
    assert result.projected_sensitive_events_next_7d is not None
    assert result.forecast_confidence in {"low", "very low"}
    assert result.severity_counts == {"high": 1, "medium": 0, "low": 0, "other": 0}
    assert result.active_cases == 1
    assert len(result.daily) == 30


def test_forecast_is_suppressed_when_event_sample_is_capped():
    events = [make_event(day) for day in range(1, 11)]
    result = analyze_risk_trends(
        events, [], window_days=30, event_limit=10, generated_at=NOW,
    )
    assert result.event_sample_limited is True
    assert result.projected_sensitive_events_next_7d is None
    assert result.forecast_confidence == "insufficient"
    assert "query limit" in result.forecast_reason


def test_forecast_is_suppressed_when_activity_is_insufficient():
    result = analyze_risk_trends(
        [make_event(1), make_event(2)], [], window_days=30, generated_at=NOW,
    )
    assert result.projected_sensitive_events_next_7d is None
    assert result.forecast_confidence == "insufficient"


def test_current_case_state_excludes_closed_cases_and_reports_unknown_severity():
    result = analyze_risk_trends(
        [], [
            make_case("open", "critical"),
            make_case("resolved", "high", "resolved"),
            make_case("false", "medium", "false_positive"),
        ],
        window_days=14, generated_at=NOW,
    )
    assert result.active_cases == 1
    assert result.severity_counts == {"high": 0, "medium": 0, "low": 0, "other": 1}
    assert result.projected_sensitive_events_next_7d is None


@pytest.mark.parametrize("kwargs", [
    {"window_days": 0}, {"window_days": 7}, {"window_days": 400},
    {"event_limit": 0}, {"case_limit": 201},
])
def test_rejects_invalid_bounds(kwargs):
    with pytest.raises(ValueError):
        analyze_risk_trends([], [], generated_at=NOW, **kwargs)


def test_rejects_naive_generation_timestamp():
    with pytest.raises(ValueError):
        analyze_risk_trends([], [], generated_at=datetime(2026, 12, 5))
