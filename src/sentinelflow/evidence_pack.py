"""Privacy-minimized, locally verifiable evidence-pack generation.

The SHA-256 manifest detects accidental modification of the exported payload.
It is not a digital signature, trusted timestamp, blockchain proof, or legal
certification. No raw customer content or direct account identifiers are exported.
"""
from __future__ import annotations

import hashlib
import json
from datetime import datetime, timezone
from typing import Any, Iterable

from sentinelflow.risk_cases import RiskCase
from sentinelflow.tenant_audit import AuditEvent


SCHEMA_VERSION = "sentinelflow.evidence-pack.v1"


def _ref(value: str | None, *, namespace: str) -> str | None:
    if value is None:
        return None
    digest = hashlib.sha256(f"sentinelflow:{namespace}:{value}".encode("utf-8")).hexdigest()
    return digest[:16]


def _canonical(value: Any) -> bytes:
    return json.dumps(value, ensure_ascii=False, sort_keys=True, separators=(",", ":")).encode("utf-8")


def build_evidence_pack(
    *,
    tenant_ref: str,
    audit_events: Iterable[AuditEvent],
    risk_cases: Iterable[RiskCase],
    period_days: int,
    generated_at: datetime | None = None,
) -> dict[str, Any]:
    """Build a bounded allowlisted evidence snapshot with a tamper-evident digest."""
    if isinstance(period_days, bool) or not 1 <= period_days <= 365:
        raise ValueError("Evidence period must be between 1 and 365 days.")
    if not isinstance(tenant_ref, str) or not tenant_ref.strip():
        raise ValueError("A tenant reference is required.")
    generated = generated_at or datetime.now(timezone.utc)
    if generated.tzinfo is None:
        raise ValueError("Generated timestamp must be timezone-aware.")

    events = []
    for event in audit_events:
        events.append({
            "occurred_at_utc": event.occurred_at.astimezone(timezone.utc).isoformat(),
            "event_type": event.event_type,
            "actor_reference": _ref(event.actor_ref, namespace="actor"),
            "target_type": event.target_type,
            "target_reference": _ref(event.target_ref, namespace="target"),
            "safe_details": {
                str(key): str(value)[:120]
                for key, value in event.details.items()
                if key in {"slug", "from_role", "to_role", "role"}
                and isinstance(value, (str, int, float))
                and not isinstance(value, bool)
            },
        })

    cases = []
    for case in risk_cases:
        cases.append({
            "case_reference": _ref(case.id, namespace="case"),
            "rule_id": str(case.rule_id)[:80],
            "severity": str(case.severity)[:20],
            "risk_score": int(case.risk_score),
            "status": str(case.status)[:30],
            "assignee_reference": _ref(case.assigned_to, namespace="member"),
            "actor_reference": _ref(case.actor_ref, namespace="actor"),
            "detected_at_utc": case.detected_at.astimezone(timezone.utc).isoformat(),
            "updated_at_utc": case.updated_at.astimezone(timezone.utc).isoformat(),
        })

    payload: dict[str, Any] = {
        "schema_version": SCHEMA_VERSION,
        "generated_at_utc": generated.astimezone(timezone.utc).isoformat(),
        "scope": {
            "tenant_reference": _ref(tenant_ref, namespace="tenant"),
            "period_days": period_days,
            "audit_event_count": len(events),
            "risk_case_count": len(cases),
            "risk_case_scope": "Current case state; latest 200 records; not filtered by the audit-event reporting period.",
        },
        "coverage": {
            "included": ["tenant security audit metadata", "risk case metadata"],
            "excluded": [
                "customer messages and ticket content",
                "raw user and membership identifiers",
                "invitation tokens and credentials",
                "free-text investigation notes",
                "identity-provider login and network telemetry",
            ],
        },
        "audit_events": events,
        "risk_cases": cases,
    }
    payload["integrity"] = {
        "algorithm": "SHA-256",
        "digest": hashlib.sha256(_canonical(payload)).hexdigest(),
        "meaning": "Payload integrity check only; not a signature, trusted timestamp, blockchain proof, or compliance certification.",
    }
    return payload


def verify_evidence_pack(pack: dict[str, Any]) -> bool:
    """Verify the canonical payload digest without trusting the supplied digest."""
    if not isinstance(pack, dict):
        return False
    integrity = pack.get("integrity")
    if not isinstance(integrity, dict) or integrity.get("algorithm") != "SHA-256":
        return False
    expected = integrity.get("digest")
    if not isinstance(expected, str) or len(expected) != 64:
        return False
    unsigned = {key: value for key, value in pack.items() if key != "integrity"}
    actual = hashlib.sha256(_canonical(unsigned)).hexdigest()
    return actual == expected
