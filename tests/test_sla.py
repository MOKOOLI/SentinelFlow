from datetime import datetime, timedelta, timezone

from sentinelflow.sla import build_sla_rows, evaluate_sla


NOW = datetime(2026, 12, 5, 12, 0, tzinfo=timezone.utc)


def test_critical_ticket_is_breached_after_one_hour():
    received = (NOW - timedelta(minutes=75)).isoformat()
    result = evaluate_sla("Critical", received, now=NOW)
    assert result["status"] == "Breached"
    assert result["target_hours"] == 1
    assert result["remaining_minutes"] < 0


def test_high_ticket_near_deadline_is_at_risk():
    received = (NOW - timedelta(hours=3, minutes=15)).isoformat()
    result = evaluate_sla("High", received, now=NOW)
    assert result["status"] == "At risk"
    assert result["remaining_minutes"] == 45


def test_normal_ticket_with_time_remaining_is_on_track():
    received = (NOW - timedelta(hours=2)).isoformat()
    result = evaluate_sla("Normal", received, now=NOW)
    assert result["status"] == "On track"
    assert result["remaining_minutes"] == 1320


def test_missing_or_naive_timestamp_is_unknown():
    assert evaluate_sla("High", None, now=NOW)["status"] == "Unknown"
    assert evaluate_sla("High", "2026-12-05T10:00:00", now=NOW)["status"] == "Unknown"


def test_rows_sort_breached_before_at_risk_and_unknown():
    rows = build_sla_rows([
        {"ticket_id": "unknown", "priority": "Normal", "received_at_utc": None},
        {"ticket_id": "risk", "priority": "High", "received_at_utc": (NOW - timedelta(hours=3, minutes=30)).isoformat()},
        {"ticket_id": "breach", "priority": "Critical", "received_at_utc": (NOW - timedelta(hours=2)).isoformat()},
    ], now=NOW)
    assert [row["ticket_id"] for row in rows] == ["breach", "risk", "unknown"]
