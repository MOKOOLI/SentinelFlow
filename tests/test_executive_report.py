from datetime import datetime, timezone

import pytest

from sentinelflow.evidence_pack import build_evidence_pack
from sentinelflow.executive_report import build_executive_report
from sentinelflow.risk_cases import RiskCase
from sentinelflow.tenant_audit import AuditEvent


NOW = datetime(2026, 12, 5, 12, 0, tzinfo=timezone.utc)


def sample_pack():
    case = RiskCase(
        id="case-secret", finding_key="finding-secret", rule_id="ROLE_GRANT",
        title="Private title not exported", severity="high", risk_score=85,
        actor_ref="actor-ref", explanation="Private explanation",
        recommended_action="Private recommendation", status="investigating",
        assigned_to="member-secret", detected_at=NOW, updated_at=NOW,
    )
    event = AuditEvent(
        occurred_at=NOW, event_type="member_role_changed", actor_ref="actor",
        target_type="membership", target_ref="target",
        details={"from_role": "analyst", "to_role": "admin"},
    )
    return build_evidence_pack(
        tenant_ref="tenant-secret", audit_events=[event], risk_cases=[case],
        period_days=30, generated_at=NOW,
    )


def test_generates_pdf_from_verified_evidence_pack():
    pdf = build_executive_report(sample_pack())
    assert pdf.startswith(b"%PDF-")
    assert len(pdf) > 1000
    assert b"Private title not exported" not in pdf
    assert b"case-secret" not in pdf


def test_rejects_tampered_pack():
    pack = sample_pack()
    pack["risk_cases"][0]["risk_score"] = 100
    with pytest.raises(ValueError, match="digest"):
        build_executive_report(pack)


def test_rejects_unsupported_schema():
    pack = sample_pack()
    pack["schema_version"] = "other.schema"
    # Rebuild a valid digest for the modified schema to exercise schema validation.
    import hashlib
    import json
    unsigned = {key: value for key, value in pack.items() if key != "integrity"}
    pack["integrity"]["digest"] = hashlib.sha256(
        json.dumps(unsigned, ensure_ascii=False, sort_keys=True, separators=(",", ":")).encode("utf-8")
    ).hexdigest()
    with pytest.raises(ValueError, match="schema"):
        build_executive_report(pack)
