"""Tenant-scoped security audit queries and privacy-safe exports."""
from __future__ import annotations

import hashlib
import json
from dataclasses import dataclass
from datetime import datetime
from typing import Any

from sentinelflow.tenant_access import Role
from sentinelflow.tenant_context import TenantContextError

EVENT_TYPES = (
    "organization_created",
    "owner_transferred",
    "member_invited",
    "invitation_accepted",
    "member_role_changed",
    "member_suspended",
    "member_reactivated",
    "resource_access_denied",
    "settings_changed",
)
_SAFE_DETAIL_KEYS = frozenset({"slug", "from_role", "to_role", "role"})


@dataclass(frozen=True, slots=True)
class AuditEvent:
    occurred_at: datetime
    event_type: str
    actor_ref: str | None
    target_type: str | None
    target_ref: str | None
    details: dict[str, str]


@dataclass(frozen=True, slots=True)
class AuditSummary:
    total: int
    last_24_hours: int
    last_7_days: int
    access_denied_7_days: int


def _authorize_audit_reader(conn) -> None:
    row = conn.execute(
        "SELECT current_setting('app.role', true), current_setting('app.tenant_id', true)"
    ).fetchone()
    if not row or row[0] not in {role.value for role in Role} or not row[1]:
        raise TenantContextError("A verified organization membership is required to view audit events.")


def _safe_details(value: Any) -> dict[str, str]:
    if isinstance(value, str):
        try:
            value = json.loads(value)
        except (ValueError, TypeError):
            return {}
    if not isinstance(value, dict):
        return {}
    safe: dict[str, str] = {}
    for key in _SAFE_DETAIL_KEYS:
        item = value.get(key)
        if isinstance(item, (str, int, float)) and not isinstance(item, bool):
            text = str(item)[:120]
            if text:
                safe[key] = text
    return safe


def _opaque_ref(value: Any) -> str | None:
    if value is None:
        return None
    digest = hashlib.sha256(str(value).encode("utf-8")).hexdigest()
    return digest[:12]


def get_audit_summary(conn) -> AuditSummary:
    """Return counts scoped by the database's active tenant RLS context."""
    _authorize_audit_reader(conn)
    row = conn.execute(
        """
        SELECT count(*),
               count(*) FILTER (WHERE created_at >= now() - interval '24 hours'),
               count(*) FILTER (WHERE created_at >= now() - interval '7 days'),
               count(*) FILTER (
                   WHERE created_at >= now() - interval '7 days'
                     AND event_type = 'resource_access_denied'
               )
        FROM public.sf_tenant_security_events
        WHERE tenant_id = current_setting('app.tenant_id', true)::uuid
        """
    ).fetchone()
    return AuditSummary(*(int(value or 0) for value in row))


def list_audit_events(
    conn, *, event_type: str | None = None, days: int = 30,
    limit: int = 100, offset: int = 0,
) -> tuple[AuditEvent, ...]:
    """List a bounded, privacy-minimized page of events in the active tenant."""
    _authorize_audit_reader(conn)
    if event_type is not None and event_type not in EVENT_TYPES:
        raise ValueError("Unknown audit event type.")
    if isinstance(days, bool) or not 1 <= days <= 365:
        raise ValueError("Audit period must be between 1 and 365 days.")
    if isinstance(limit, bool) or not 1 <= limit <= 200:
        raise ValueError("Audit page size must be between 1 and 200.")
    if isinstance(offset, bool) or not 0 <= offset <= 100_000:
        raise ValueError("Invalid audit page offset.")
    rows = conn.execute(
        """
        SELECT created_at, event_type, actor_user_id, target_type, target_ref, details
        FROM public.sf_tenant_security_events
        WHERE tenant_id = current_setting('app.tenant_id', true)::uuid
          AND created_at >= now() - (%s * interval '1 day')
          AND (%s IS NULL OR event_type = %s)
        ORDER BY created_at DESC, id DESC
        LIMIT %s OFFSET %s
        """,
        (days, event_type, event_type, limit, offset),
    ).fetchall()
    return tuple(
        AuditEvent(
            occurred_at=row[0],
            event_type=str(row[1]),
            actor_ref=_opaque_ref(row[2]),
            target_type=str(row[3])[:40] if row[3] else None,
            target_ref=_opaque_ref(row[4]),
            details=_safe_details(row[5]),
        )
        for row in rows
    )


def export_audit_rows(events: tuple[AuditEvent, ...]) -> list[dict[str, str]]:
    """Build export rows without raw user IDs, target IDs or unrestricted JSON."""
    result = []
    for event in events:
        result.append({
            "occurred_at_utc": event.occurred_at.isoformat(),
            "event_type": event.event_type,
            "actor_reference": event.actor_ref or "",
            "target_type": event.target_type or "",
            "target_reference": event.target_ref or "",
            "safe_details": json.dumps(event.details, sort_keys=True),
        })
    return result
