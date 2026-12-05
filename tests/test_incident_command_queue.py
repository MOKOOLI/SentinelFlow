from datetime import datetime, timedelta, timezone

from sentinelflow.incident_response import rank_active_cases, summarize_queue
from sentinelflow.risk_cases import RiskCase


def case(case_id, severity, score, status="open", assigned_to=None, age_minutes=0):
    now = datetime.now(timezone.utc)
    return RiskCase(
        id=case_id, finding_key=f"finding-{case_id}", rule_id="RULE",
        title=f"Case {case_id}", severity=severity, risk_score=score,
        actor_ref="opaque-ref", explanation="Synthetic test reason",
        recommended_action="Review", status=status, assigned_to=assigned_to,
        detected_at=now - timedelta(minutes=age_minutes),
        updated_at=now - timedelta(minutes=age_minutes),
    )


def test_rank_active_cases_prioritizes_severity_then_score_then_recency():
    cases = [
        case("medium", "medium", 95),
        case("high-low", "high", 70),
        case("high-top", "high", 90),
        case("closed", "high", 99, status="resolved"),
    ]
    ranked = rank_active_cases(cases)
    assert [item.id for item in ranked] == ["high-top", "high-low", "medium"]


def test_rank_active_cases_excludes_false_positive_and_resolved():
    ranked = rank_active_cases([
        case("open", "low", 30),
        case("resolved", "high", 90, status="resolved"),
        case("fp", "high", 99, status="false_positive"),
    ])
    assert [item.id for item in ranked] == ["open"]


def test_summarize_queue_reports_operational_workload():
    summary = summarize_queue([
        case("h1", "high", 90, assigned_to=None),
        case("h2", "high", 80, status="investigating", assigned_to="member"),
        case("m1", "medium", 60, assigned_to=None),
        case("l1", "low", 20),
        case("done", "high", 100, status="resolved"),
    ])
    assert summary == {
        "active": 4,
        "high": 2,
        "medium": 1,
        "low": 1,
        "unassigned": 3,
        "investigating": 1,
    }


def test_empty_queue_summary_is_zeroed():
    assert summarize_queue([]) == {
        "active": 0, "high": 0, "medium": 0, "low": 0,
        "unassigned": 0, "investigating": 0,
    }


def test_rank_active_cases_uses_newest_update_as_tiebreaker():
    older = case("older", "high", 85, age_minutes=60)
    newer = case("newer", "high", 85, age_minutes=5)
    ranked = rank_active_cases([older, newer])
    assert [item.id for item in ranked] == ["newer", "older"]
