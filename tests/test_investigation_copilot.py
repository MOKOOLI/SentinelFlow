from datetime import datetime, timedelta, timezone

import pytest

from sentinelflow.investigation_copilot import build_investigation_brief, render_brief_markdown
from sentinelflow.risk_cases import RiskCase
from sentinelflow.threat_detection import DetectionEvent

NOW = datetime(2026, 12, 5, 12, tzinfo=timezone.utc)


def make_case(**overrides):
    values = dict(
        id="12345678-1234-5678-1234-567812345678",
        finding_key="ADMIN_ROLE_GRANT:actor:20261205",
        rule_id="ADMIN_ROLE_GRANT",
        title="Administrative privilege granted",
        severity="high",
        risk_score=75,
        actor_ref="actor-ref-abc123",
        explanation="A role change was recorded.",
        recommended_action="Verify the approval.",
        status="open",
        assigned_to=None,
        detected_at=NOW,
        updated_at=NOW,
    )
    values.update(overrides)
    return RiskCase(**values)


def event(event_type, *, actor="actor-ref-abc123", at=NOW - timedelta(minutes=5), details=None):
    return DetectionEvent(at, event_type, actor, details or {})


def test_brief_includes_only_same_actor_allowlisted_events():
    events = [
        event("member_role_changed", details={"to_role": "admin", "secret": "never"}),
        event("member_invited"),
        event("member_invited", actor="another-actor"),
        event("unknown_event"),
        event("member_invited", at=NOW - timedelta(hours=25)),
    ]
    brief = build_investigation_brief(make_case(), events, generated_at=NOW)
    assert len(brief.evidence) == 2
    assert {item.event_label for item in brief.evidence} == {"Member role changed", "Member invitation created"}
    assert brief.evidence[0].safe_details == (("to_role", "admin"),)
    assert "secret" not in render_brief_markdown(brief)
    assert "another-actor" not in render_brief_markdown(brief)


def test_brief_separates_facts_from_hypotheses():
    brief = build_investigation_brief(make_case(), [], generated_at=NOW)
    assert any("No matching allowlisted events" in item for item in brief.observed_facts)
    assert brief.hypotheses_to_validate


def test_source_cap_is_explicitly_disclosed():
    brief = build_investigation_brief(make_case(), [event("member_invited")], source_scan_limited=True, generated_at=NOW)
    assert any("row limit" in item for item in brief.limitations)
    assert brief.source_scan_limited


def test_evidence_is_bounded_and_reports_truncation():
    events = [event("member_invited", at=NOW - timedelta(minutes=i)) for i in range(5)]
    brief = build_investigation_brief(make_case(), events, max_evidence=3, generated_at=NOW)
    assert len(brief.evidence) == 3
    assert brief.evidence_truncated
    assert any("latest 3" in item for item in brief.limitations)


def test_invalid_limit_and_naive_time_are_rejected():
    with pytest.raises(ValueError):
        build_investigation_brief(make_case(), [], max_evidence=0, generated_at=NOW)
    with pytest.raises(ValueError):
        build_investigation_brief(make_case(detected_at=NOW.replace(tzinfo=None)), [], generated_at=NOW)


def test_future_events_are_not_included():
    brief = build_investigation_brief(make_case(), [event("member_invited", at=NOW + timedelta(minutes=1))], generated_at=NOW)
    assert not brief.evidence
