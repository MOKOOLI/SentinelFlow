from datetime import datetime, timezone

from sentinelflow.evidence_pack import build_evidence_pack, verify_evidence_pack
from sentinelflow.risk_cases import RiskCase
from sentinelflow.tenant_audit import AuditEvent


NOW = datetime(2026, 12, 5, 12, 0, tzinfo=timezone.utc)


def make_case():
    return RiskCase(
        id="raw-case-id", finding_key="private-finding-key", rule_id="ROLE_GRANT",
        title="Sensitive title is intentionally excluded", severity="high", risk_score=85,
        actor_ref="actor-pseudoref", explanation="Free text excluded from pack",
        recommended_action="Free text excluded from pack", status="open",
        assigned_to="raw-user-id", detected_at=NOW, updated_at=NOW,
    )


def make_event():
    return AuditEvent(
        occurred_at=NOW, event_type="member_role_changed",
        actor_ref="actor-hash", target_type="membership", target_ref="target-hash",
        details={"from_role": "analyst", "to_role": "admin", "private_note": "do not export"},
    )


def test_builds_minimized_pack_with_verifiable_digest():
    pack = build_evidence_pack(
        tenant_ref="tenant-uuid", audit_events=[make_event()],
        risk_cases=[make_case()], period_days=30, generated_at=NOW,
    )
    assert verify_evidence_pack(pack)
    assert pack["scope"]["audit_event_count"] == 1
    assert pack["scope"]["risk_case_count"] == 1
    assert pack["audit_events"][0]["safe_details"] == {
        "from_role": "analyst", "to_role": "admin"
    }
    serialized = str(pack)
    for forbidden in (
        "raw-case-id", "raw-user-id", "private-finding-key",
        "Sensitive title", "Free text excluded", "do not export",
    ):
        assert forbidden not in serialized


def test_tampering_invalidates_digest():
    pack = build_evidence_pack(
        tenant_ref="tenant-uuid", audit_events=[make_event()],
        risk_cases=[make_case()], period_days=30, generated_at=NOW,
    )
    pack["risk_cases"][0]["risk_score"] = 1
    assert not verify_evidence_pack(pack)


def test_digest_is_deterministic_for_same_snapshot_and_timestamp():
    kwargs = dict(
        tenant_ref="tenant-uuid", audit_events=[make_event()],
        risk_cases=[make_case()], period_days=30, generated_at=NOW,
    )
    first = build_evidence_pack(**kwargs)
    second = build_evidence_pack(**kwargs)
    assert first["integrity"]["digest"] == second["integrity"]["digest"]


def test_rejects_invalid_period_and_naive_timestamp():
    import pytest

    with pytest.raises(ValueError):
        build_evidence_pack(
            tenant_ref="tenant-uuid", audit_events=[], risk_cases=[],
            period_days=0, generated_at=NOW,
        )
    with pytest.raises(ValueError):
        build_evidence_pack(
            tenant_ref="tenant-uuid", audit_events=[], risk_cases=[],
            period_days=30, generated_at=datetime(2026, 12, 5, 12, 0),
        )


def test_rejects_modified_digest_and_wrong_algorithm():
    pack = build_evidence_pack(
        tenant_ref="tenant-uuid", audit_events=[], risk_cases=[],
        period_days=7, generated_at=NOW,
    )
    pack["integrity"]["algorithm"] = "MD5"
    assert not verify_evidence_pack(pack)
