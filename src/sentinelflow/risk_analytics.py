"""Transparent risk-trend analytics over bounded tenant audit snapshots.

This module uses descriptive statistics and a simple linear trend only. It does
not estimate breach probability, classify malicious intent, or replace review.
"""
from __future__ import annotations

from collections import Counter
from dataclasses import dataclass
from datetime import date, datetime, timedelta, timezone
from typing import Iterable

from sentinelflow.risk_cases import RiskCase
from sentinelflow.tenant_audit import AuditEvent


SENSITIVE_EVENT_TYPES = frozenset({
    "resource_access_denied",
    "member_role_changed",
    "member_suspended",
    "member_reactivated",
    "member_invited",
    "owner_transferred",
})
_ALLOWED_WINDOWS = frozenset({14, 30, 90, 180, 365})


@dataclass(frozen=True, slots=True)
class DailyRiskPoint:
    day: date
    total_events: int
    sensitive_events: int


@dataclass(frozen=True, slots=True)
class RiskTrendAnalysis:
    generated_at: datetime
    window_days: int
    daily: tuple[DailyRiskPoint, ...]
    total_events: int
    sensitive_events: int
    baseline_daily_average: float
    recent_daily_average: float
    direction: str
    direction_delta: float
    projected_sensitive_events_next_7d: float | None
    forecast_confidence: str
    forecast_reason: str
    severity_counts: dict[str, int]
    active_cases: int
    event_sample_limited: bool
    case_sample_limited: bool


def _linear_forecast(values: list[int], horizon: int = 7) -> float:
    """Project a non-negative count using ordinary least squares."""
    n = len(values)
    if n < 2:
        return 0.0
    mean_x = (n - 1) / 2
    mean_y = sum(values) / n
    denominator = sum((x - mean_x) ** 2 for x in range(n))
    if denominator == 0:
        return max(0.0, mean_y * horizon)
    slope = sum((x - mean_x) * (value - mean_y) for x, value in enumerate(values)) / denominator
    intercept = mean_y - slope * mean_x
    return round(sum(max(0.0, intercept + slope * (n + step)) for step in range(horizon)), 1)


def analyze_risk_trends(
    events: Iterable[AuditEvent],
    cases: Iterable[RiskCase],
    *,
    window_days: int = 30,
    event_limit: int = 200,
    case_limit: int = 200,
    generated_at: datetime | None = None,
) -> RiskTrendAnalysis:
    """Summarize event trends and cautiously forecast sensitive-event volume."""
    if isinstance(window_days, bool) or window_days not in _ALLOWED_WINDOWS:
        raise ValueError("Trend window must be 14, 30, 90, 180, or 365 days.")
    if isinstance(event_limit, bool) or not 1 <= event_limit <= 200:
        raise ValueError("Event sample limit must be between 1 and 200.")
    if isinstance(case_limit, bool) or not 1 <= case_limit <= 200:
        raise ValueError("Case sample limit must be between 1 and 200.")
    reference = generated_at or datetime.now(timezone.utc)
    if reference.tzinfo is None:
        raise ValueError("Analysis timestamp must be timezone-aware.")

    event_rows = tuple(events)
    case_rows = tuple(cases)
    event_sample_limited = len(event_rows) >= event_limit
    case_sample_limited = len(case_rows) >= case_limit

    end_day = reference.astimezone(timezone.utc).date()
    start_day = end_day - timedelta(days=window_days - 1)
    daily_counts: dict[date, list[int]] = {
        start_day + timedelta(days=index): [0, 0]
        for index in range(window_days)
    }
    for event in event_rows:
        if event.occurred_at.tzinfo is None:
            continue
        event_day = event.occurred_at.astimezone(timezone.utc).date()
        if event_day not in daily_counts:
            continue
        daily_counts[event_day][0] += 1
        if event.event_type in SENSITIVE_EVENT_TYPES:
            daily_counts[event_day][1] += 1

    daily = tuple(
        DailyRiskPoint(day=day, total_events=counts[0], sensitive_events=counts[1])
        for day, counts in sorted(daily_counts.items())
    )
    sensitive_series = [point.sensitive_events for point in daily]
    midpoint = window_days // 2
    baseline = sum(sensitive_series[:midpoint]) / midpoint
    recent = sum(sensitive_series[midpoint:]) / (window_days - midpoint)
    delta = recent - baseline
    if delta >= 0.25 and recent > baseline * 1.2:
        direction = "increasing"
    elif delta <= -0.25 and recent < baseline * 0.8:
        direction = "decreasing"
    else:
        direction = "stable"

    active_cases = [
        case for case in case_rows
        if str(case.status).lower() not in {"resolved", "false_positive"}
    ]
    severity_counts = Counter(str(case.severity).lower() for case in active_cases)
    severity_summary = {
        "high": severity_counts.get("high", 0),
        "medium": severity_counts.get("medium", 0),
        "low": severity_counts.get("low", 0),
        "other": sum(count for severity, count in severity_counts.items()
                     if severity not in {"high", "medium", "low"}),
    }

    nonzero_days = sum(value > 0 for value in sensitive_series)
    if window_days < 14:
        forecast_reason = "A minimum 14-day window is required."
    elif event_sample_limited:
        forecast_reason = "The event sample reached its query limit; trend coverage may be incomplete."
    elif len(event_rows) < 10 or nonzero_days < 4:
        forecast_reason = "Not enough sensitive activity across distinct days for a directional forecast."
    else:
        forecast_reason = "Directional estimate from a simple linear trend; not a breach probability."
    can_forecast = not event_sample_limited and len(event_rows) >= 10 and nonzero_days >= 4
    projected = _linear_forecast(sensitive_series) if can_forecast else None
    if projected is None:
        confidence = "insufficient"
    elif window_days >= 30 and len(event_rows) >= 25 and nonzero_days >= 8:
        confidence = "low"
    else:
        confidence = "very low"

    return RiskTrendAnalysis(
        generated_at=reference.astimezone(timezone.utc),
        window_days=window_days,
        daily=daily,
        total_events=sum(point.total_events for point in daily),
        sensitive_events=sum(sensitive_series),
        baseline_daily_average=round(baseline, 3),
        recent_daily_average=round(recent, 3),
        direction=direction,
        direction_delta=round(delta, 3),
        projected_sensitive_events_next_7d=projected,
        forecast_confidence=confidence,
        forecast_reason=forecast_reason,
        severity_counts=severity_summary,
        active_cases=len(active_cases),
        event_sample_limited=event_sample_limited,
        case_sample_limited=case_sample_limited,
    )
