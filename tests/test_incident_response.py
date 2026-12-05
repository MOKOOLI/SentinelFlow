from datetime import datetime, timezone

import pytest

from sentinelflow.incident_response import build_response_plan
from sentinelflow.risk_cases import RiskCase


def make_case(severity="high", status="open"):
    now = datetime.now(timezone.utc)
    return RiskCase(
        id="case-1", finding_key="finding-1", rule_id="RULE-1",
        title="Unusual role activity", severity=severity, risk_score=85,
        actor_ref="actor-ref", explanation="Repeated privileged changes",
        recommended_action="Review activity", status=status, assigned_to=None,
        detected_at=now, updated_at=now,
    )


def test_high_case_gets_p1_human_led_plan():
    plan = build_response_plan(make_case())
    assert plan is not None
    assert plan.priority == "P1"
    assert plan.automation_enabled is False
    assert len(plan.steps) >= 6
    assert any(step.key == "containment_review" for step in plan.steps)


@pytest.mark.parametrize(("severity", "priority"), [("medium", "P2"), ("low", "P3")])
def test_medium_and_low_cases_get_scaled_plans(severity, priority):
    plan = build_response_plan(make_case(severity=severity))
    assert plan is not None
    assert plan.priority == priority


@pytest.mark.parametrize("status", ["resolved", "false_positive"])
def test_closed_case_has_no_active_response_plan(status):
    assert build_response_plan(make_case(status=status)) is None


def test_unknown_severity_falls_back_to_review_plan():
    plan = build_response_plan(make_case(severity="critical"))
    assert plan is not None
    assert plan.priority == "Review"
