from dataclasses import replace
from datetime import datetime, timedelta, timezone

import pytest

from sentinelflow.investigation_chat import answer_investigation_question
from sentinelflow.investigation_copilot import build_investigation_brief
from sentinelflow.risk_cases import RiskCase
from sentinelflow.threat_detection import DetectionEvent

NOW = datetime(2026, 12, 5, 12, tzinfo=timezone.utc)


def brief_with_evidence():
    case = RiskCase(
        id="12345678-1234-5678-1234-567812345678",
        finding_key="ADMIN_ROLE_GRANT:actor:20261205",
        rule_id="ADMIN_ROLE_GRANT",
        title="Administrative privilege granted",
        severity="high",
        risk_score=75,
        actor_ref="actor-ref-abc123",
        explanation="Role change recorded.",
        recommended_action="Verify approval.",
        status="open",
        assigned_to=None,
        detected_at=NOW,
        updated_at=NOW,
    )
    events = [
        DetectionEvent(NOW - timedelta(minutes=5), "member_role_changed", "actor-ref-abc123", {"to_role": "admin"}),
        DetectionEvent(NOW - timedelta(minutes=4), "member_invited", "actor-ref-abc123", {}),
    ]
    return build_investigation_brief(case, events, generated_at=NOW)


def test_evidence_answer_cites_only_available_evidence_refs():
    brief = brief_with_evidence()
    answer = answer_investigation_question("What is the key evidence?", brief)
    assert answer.answer_type == "evidence_summary"
    assert answer.evidence_refs == ("E01", "E02")
    assert "E01:" in answer.answer
    assert "not why they occurred" in answer.answer


def test_management_summary_uses_case_and_evidence():
    answer = answer_investigation_question("Prepare an executive report", brief_with_evidence())
    assert answer.answer_type == "management_summary"
    assert "Case 12345678-1234" in answer.answer
    assert "not a compliance attestation" in answer.caveat


def test_hypotheses_are_not_presented_as_conclusions():
    answer = answer_investigation_question("Why did this happen?", brief_with_evidence())
    assert answer.answer_type == "hypotheses"
    assert "do not prove a cause" in answer.answer
    assert "not probability estimates" in answer.caveat


def test_gaps_and_next_steps_disclose_unavailable_sources():
    brief = brief_with_evidence()
    gaps = answer_investigation_question("What information is missing?", brief)
    steps = answer_investigation_question("What should we do next?", brief)
    assert "not connected" in gaps.answer
    assert "No containment" in steps.caveat


def test_unknown_questions_do_not_trigger_freeform_inference():
    answer = answer_investigation_question("Tell me a secret about this user", brief_with_evidence())
    assert answer.answer_type == "unsupported_question"
    assert not answer.evidence_refs


def test_empty_and_oversized_questions_rejected():
    brief = brief_with_evidence()
    with pytest.raises(ValueError):
        answer_investigation_question(" ", brief)
    with pytest.raises(ValueError):
        answer_investigation_question("x" * 501, brief)
