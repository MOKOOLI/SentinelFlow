"""Deterministic, explainable threat signals over tenant audit events.

This is a rules engine over the existing security-event ledger, not live
network/IdP telemetry, an ML classifier, or an automated response system.
"""
from __future__ import annotations

import hashlib
from collections import defaultdict
from dataclasses import dataclass
from datetime import datetime, timedelta, timezone
from typing import Any

from sentinelflow.tenant_access import Role
from sentinelflow.tenant_context import TenantContextError

MAX_SCAN_ROWS = 5_000
_ALLOWED_HOURS = frozenset({24, 72, 168})


@dataclass(frozen=True, slots=True)
class DetectionEvent:
    occurred_at: datetime
    event_type: str
    actor_ref: str | None
    details: dict[str, str]


@dataclass(frozen=True, slots=True)
class RiskFinding:
    finding_key: str
    rule_id: str
    title: str
    severity: str
    score: int
    actor_ref: str
    detected_at: datetime
    event_count: int
    explanation: str
    recommended_action: str


@dataclass(frozen=True, slots=True)
class RiskSnapshot:
    scanned_events: int
    findings: tuple[RiskFinding, ...]
    high_count: int
    medium_count: int
    generated_at: datetime


def _opaque_actor(value: Any) -> str:
    return hashlib.sha256(str(value).encode("utf-8")).hexdigest()[:12]


def load_detection_events(conn, *, hours: int = 168, limit: int = MAX_SCAN_ROWS) -> tuple[DetectionEvent, ...]:
    """Read a bounded tenant-only event window under the active RLS context."""
    if isinstance(hours, bool) or hours not in _ALLOWED_HOURS:
        raise ValueError("Detection window must be 24, 72, or 168 hours.")
    if isinstance(limit, bool) or not 1 <= limit <= MAX_SCAN_ROWS:
        raise ValueError("Detection scan limit is out of range.")
    context = conn.execute(
        "SELECT current_setting('app.role', true), current_setting('app.tenant_id', true)"
    ).fetchone()
    if not context or context[0] not in {role.value for role in Role} or not context[1]:
        raise TenantContextError("A verified organization membership is required for threat analysis.")
    rows = conn.execute(
        """
        SELECT created_at, event_type, actor_user_id, details
        FROM public.sf_tenant_security_events
        WHERE tenant_id = current_setting('app.tenant_id', true)::uuid
          AND created_at >= now() - (%s * interval '1 hour')
        ORDER BY created_at DESC, id DESC
        LIMIT %s
        """,
        (hours, limit),
    ).fetchall()
    result = []
    for occurred_at, event_type, actor, details in rows:
        if isinstance(details, str):
            # Do not expose arbitrary JSON values to the rule engine.
            import json
            try:
                details = json.loads(details)
            except (ValueError, TypeError):
                details = {}
        safe_details = {}
        if isinstance(details, dict):
            for key in ("from_role", "to_role", "role"):
                value = details.get(key)
                if isinstance(value, str) and len(value) <= 32:
                    safe_details[key] = value
        result.append(DetectionEvent(
            occurred_at=occurred_at,
            event_type=str(event_type),
            actor_ref=_opaque_actor(actor) if actor is not None else None,
            details=safe_details,
        ))
    return tuple(result)


def evaluate_threats(
    events: tuple[DetectionEvent, ...] | list[DetectionEvent],
    *,
    now: datetime | None = None,
) -> RiskSnapshot:
    """Evaluate transparent burst and privilege-change rules; never auto-block."""
    reference = now or datetime.now(timezone.utc)
    if reference.tzinfo is None:
        raise ValueError("Reference time must be timezone-aware.")
    normalized = sorted(
        (event for event in events if event.occurred_at.tzinfo is not None),
        key=lambda item: item.occurred_at,
    )
    by_actor: dict[str, list[DetectionEvent]] = defaultdict(list)
    for event in normalized:
        if event.actor_ref:
            by_actor[event.actor_ref].append(event)

    findings: list[RiskFinding] = []

    def add(actor: str, rule: str, title: str, severity: str, score: int,
            at: datetime, count: int, explanation: str, action: str) -> None:
        key = f"{rule}:{actor}:{at.replace(second=0, microsecond=0).isoformat()}"
        findings.append(RiskFinding(
            finding_key=key, rule_id=rule, title=title, severity=severity,
            score=score, actor_ref=actor, detected_at=at, event_count=count,
            explanation=explanation, recommended_action=action,
        ))

    for actor, actor_events in by_actor.items():
        denials = [e for e in actor_events if e.event_type == "resource_access_denied"]
        for current in denials:
            window = [e for e in denials if current.occurred_at - timedelta(minutes=15) < e.occurred_at <= current.occurred_at]
            if len(window) >= 5:
                add(actor, "AUTHZ_DENIAL_BURST", "Repeated access denials", "high", 85,
                    current.occurred_at, len(window),
                    f"{len(window)} access-denied events by one actor within 15 minutes.",
                    "Verify the actor's access needs and inspect the related audit records.")
                break

        changes = [e for e in actor_events if e.event_type in {
            "member_role_changed", "member_suspended", "member_reactivated"
        }]
        for current in changes:
            window = [e for e in changes if current.occurred_at - timedelta(minutes=60) < e.occurred_at <= current.occurred_at]
            if len(window) >= 3:
                add(actor, "MEMBERSHIP_CHANGE_BURST", "Unusual membership-change burst", "medium", 65,
                    current.occurred_at, len(window),
                    f"{len(window)} membership or role changes by one actor within 60 minutes.",
                    "Review the change sequence and confirm it matches an approved admin task.")
                break

        invites = [e for e in actor_events if e.event_type == "member_invited"]
        for current in invites:
            window = [e for e in invites if current.occurred_at - timedelta(minutes=60) < e.occurred_at <= current.occurred_at]
            if len(window) >= 8:
                add(actor, "INVITATION_BURST", "High-volume invitation activity", "medium", 60,
                    current.occurred_at, len(window),
                    f"{len(window)} invitations created by one actor within 60 minutes.",
                    "Confirm the invitations were expected and review the invited roles.")
                break

        for event in actor_events:
            if event.event_type == "member_role_changed" and event.details.get("to_role") == "admin":
                add(actor, "ADMIN_ROLE_GRANT", "Administrative privilege granted", "high", 75,
                    event.occurred_at, 1,
                    "An actor changed a member's role to Admin.",
                    "Confirm the recipient and approval for this privilege change.")
            elif event.event_type == "owner_transferred":
                add(actor, "OWNERSHIP_TRANSFER", "Organization ownership transferred", "high", 90,
                    event.occurred_at, 1,
                    "An organization ownership-transfer event was recorded.",
                    "Verify the transfer with the organization owner.")

    findings.sort(key=lambda item: (item.score, item.detected_at), reverse=True)
    # A finding is current only if its triggering timestamp is inside the
    # supplied analysis window; the caller controls the event query window.
    high = sum(item.severity == "high" for item in findings)
    medium = sum(item.severity == "medium" for item in findings)
    return RiskSnapshot(
        scanned_events=len(events), findings=tuple(findings),
        high_count=high, medium_count=medium, generated_at=reference,
    )
