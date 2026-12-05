from dataclasses import replace
from datetime import datetime, timedelta, timezone
import json
from types import SimpleNamespace

import pytest

from sentinelflow.investigation_copilot import build_investigation_brief
from sentinelflow.investigation_gateway import (
    InvestigationGatewayError,
    _build_minimized_payload,
    generate_investigation_analysis,
    gateway_enabled,
)
from sentinelflow.risk_cases import RiskCase
from sentinelflow.threat_detection import DetectionEvent

NOW = datetime(2026, 12, 5, 12, tzinfo=timezone.utc)


@pytest.fixture(autouse=True)
def enable_gateway_for_tests(monkeypatch):
    monkeypatch.setenv("SENTINELFLOW_INVESTIGATION_AI_ENABLED", "true")


class FakeClient:
    def __init__(self, content):
        self.payload = None
        self.content = content
        self.chat = SimpleNamespace(completions=SimpleNamespace(create=self.create))

    def create(self, **kwargs):
        self.payload = kwargs
        return SimpleNamespace(choices=[SimpleNamespace(message=SimpleNamespace(content=self.content))])


def make_brief():
    case = RiskCase(
        id="12345678-1234-5678-1234-567812345678",
        finding_key="ADMIN_ROLE_GRANT:actor:20261205",
        rule_id="ADMIN_ROLE_GRANT",
        title="Sensitive case title must not leave the app",
        severity="high",
        risk_score=75,
        actor_ref="actor-ref-secret",
        explanation="Raw explanation must not leave the app.",
        recommended_action="Private recommended action must not leave the app.",
        status="open",
        assigned_to=None,
        detected_at=NOW,
        updated_at=NOW,
    )
    events = [DetectionEvent(
        NOW - timedelta(minutes=5), "member_role_changed", "actor-ref-secret",
        {"to_role": "admin", "private_note": "do not send", "email": "private@example.test"},
    )]
    return build_investigation_brief(case, events, generated_at=NOW)


def valid_json(ref="E01"):
    return json.dumps({
        "summary": "One allowlisted role-change event is recorded.",
        "findings": [{"claim": "An admin role was recorded.", "evidence_refs": [ref]}],
        "information_gaps": ["Approval context is unavailable."],
        "recommended_checks": ["Verify the approved change request."],
    })


def test_gateway_is_disabled_unless_explicitly_enabled():
    assert not gateway_enabled({})
    assert not gateway_enabled({"SENTINELFLOW_INVESTIGATION_AI_ENABLED": "1"})
    assert gateway_enabled({"SENTINELFLOW_INVESTIGATION_AI_ENABLED": "true"})



def test_service_layer_blocks_calls_when_feature_flag_is_off(monkeypatch):
    monkeypatch.delenv("SENTINELFLOW_INVESTIGATION_AI_ENABLED", raising=False)
    client = FakeClient(valid_json())
    with pytest.raises(InvestigationGatewayError, match="disabled"):
        generate_investigation_analysis(make_brief(), api_key="test-key", client=client)
    assert client.payload is None


def test_payload_excludes_titles_ids_actor_refs_and_free_text():
    payload, refs = _build_minimized_payload(make_brief())
    encoded = json.dumps(payload)
    assert refs == {"E01"}
    for forbidden in (
        "Sensitive case title", "12345678", "actor-ref-secret", "Raw explanation",
        "Private recommended action", "private@example.test", "do not send",
    ):
        assert forbidden not in encoded
    assert payload["evidence"][0]["role_metadata"] == {"to_role": "admin"}


def test_valid_output_is_parsed_and_evidence_refs_checked():
    client = FakeClient(valid_json())
    result = generate_investigation_analysis(make_brief(), api_key="test-key", client=client)
    assert result.evidence_refs == ("E01",)
    assert result.findings[0]["evidence_refs"] == ("E01",)
    assert client.payload["max_tokens"] == 900
    assert client.payload["response_format"] == {"type": "json_object"}


def test_unknown_evidence_reference_is_rejected():
    with pytest.raises(InvestigationGatewayError, match="outside this brief"):
        generate_investigation_analysis(
            make_brief(), api_key="test-key", client=FakeClient(valid_json("E99"))
        )


def test_extra_response_fields_are_rejected():
    data = json.loads(valid_json())
    data["action"] = "disable account"
    with pytest.raises(InvestigationGatewayError, match="required schema"):
        generate_investigation_analysis(
            make_brief(), api_key="test-key", client=FakeClient(json.dumps(data))
        )


def test_provider_exception_does_not_leak_exception_text():
    class Broken:
        def create(self, **kwargs):
            raise RuntimeError("private token sk-test-secret")
    client = SimpleNamespace(chat=SimpleNamespace(completions=SimpleNamespace(create=Broken().create)))
    with pytest.raises(InvestigationGatewayError) as error:
        generate_investigation_analysis(make_brief(), api_key="test-key", client=client)
    assert "private token" not in str(error.value)
    assert "sk-test-secret" not in str(error.value)


def test_invalid_response_and_oversized_output_are_rejected():
    for content in ("not json", " " * 6001):
        with pytest.raises(InvestigationGatewayError):
            generate_investigation_analysis(make_brief(), api_key="test-key", client=FakeClient(content))
