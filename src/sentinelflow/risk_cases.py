"""Tenant-isolated persistent case management for risk findings."""
from __future__ import annotations

from dataclasses import dataclass
from datetime import datetime
from typing import Iterable
from uuid import UUID

from sentinelflow.tenant_access import Role
from sentinelflow.tenant_context import TenantContextError

_REVIEW_ROLES = {Role.OWNER.value, Role.ADMIN.value, Role.AUDITOR.value}
_STATUSES = {"open", "investigating", "resolved", "false_positive"}


@dataclass(frozen=True, slots=True)
class RiskCase:
    id: str
    finding_key: str
    rule_id: str
    title: str
    severity: str
    risk_score: int
    actor_ref: str
    explanation: str
    recommended_action: str
    status: str
    assigned_to: str | None
    detected_at: datetime
    updated_at: datetime


def _context(conn, *, write: bool = False) -> tuple[str, str, str]:
    row = conn.execute(
        "SELECT current_setting('app.user_id', true), current_setting('app.tenant_id', true), current_setting('app.role', true)"
    ).fetchone()
    if not row or not all(row):
        raise TenantContextError("A verified organization context is required.")
    try:
        user_id, tenant_id = str(UUID(row[0])), str(UUID(row[1]))
    except (ValueError, TypeError, AttributeError) as exc:
        raise TenantContextError("Invalid organization context.") from exc
    if row[2] not in {role.value for role in Role}:
        raise TenantContextError("Unknown organization role.")
    if write and row[2] not in _REVIEW_ROLES:
        raise PermissionError("Only Owners, Admins, and Auditors may manage risk cases.")
    return user_id, tenant_id, row[2]


def sync_risk_findings(conn, findings: Iterable, *, opened_by: str) -> int:
    """Insert new findings idempotently; never reset existing review decisions."""
    user_id, tenant_id, _ = _context(conn, write=True)
    if str(UUID(opened_by)) != user_id:
        raise PermissionError("Case creator must be the authenticated user.")
    created = 0
    for finding in findings:
        row = conn.execute(
            """
            INSERT INTO public.sf_risk_cases
                (tenant_id, finding_key, rule_id, title, severity, risk_score,
                 actor_ref, explanation, recommended_action, opened_by, detected_at)
            VALUES (current_setting('app.tenant_id', true)::uuid, %s, %s, %s,
                    %s, %s, %s, %s, %s, current_setting('app.user_id', true)::uuid, %s)
            ON CONFLICT (tenant_id, finding_key) DO NOTHING
            RETURNING id
            """,
            (finding.finding_key, finding.rule_id, finding.title, finding.severity,
             finding.score, finding.actor_ref, finding.explanation,
             finding.recommended_action, finding.detected_at),
        ).fetchone()
        if row:
            created += 1
            conn.execute(
                """
                INSERT INTO public.sf_risk_case_history
                    (tenant_id, case_id, actor_user_id, action, to_value)
                VALUES (current_setting('app.tenant_id', true)::uuid, %s,
                        current_setting('app.user_id', true)::uuid, 'case_created', %s)
                """,
                (row[0], finding.rule_id),
            )
    return created


def list_risk_cases(conn, *, status: str | None = None, limit: int = 100) -> tuple[RiskCase, ...]:
    _context(conn)
    if status is not None and status not in _STATUSES:
        raise ValueError("Unknown case status.")
    if isinstance(limit, bool) or not 1 <= limit <= 200:
        raise ValueError("Case page size must be between 1 and 200.")
    rows = conn.execute(
        """
        SELECT id, finding_key, rule_id, title, severity, risk_score, actor_ref,
               explanation, recommended_action, status, assigned_to, detected_at, updated_at
        FROM public.sf_risk_cases
        WHERE tenant_id = current_setting('app.tenant_id', true)::uuid
          AND (%s IS NULL OR status = %s)
        ORDER BY CASE severity WHEN 'high' THEN 0 ELSE 1 END, updated_at DESC
        LIMIT %s
        """,
        (status, status, limit),
    ).fetchall()
    return tuple(RiskCase(
        id=str(row[0]), finding_key=row[1], rule_id=row[2], title=row[3],
        severity=row[4], risk_score=int(row[5]), actor_ref=row[6],
        explanation=row[7], recommended_action=row[8], status=row[9],
        assigned_to=str(row[10]) if row[10] else None,
        detected_at=row[11], updated_at=row[12],
    ) for row in rows)


def update_risk_case(
    conn, *, case_id: str, status: str, assigned_to: str | None = None,
    note: str | None = None,
) -> None:
    user_id, tenant_id, _ = _context(conn, write=True)
    try:
        safe_case_id = str(UUID(case_id))
        safe_assignee = str(UUID(assigned_to)) if assigned_to else None
    except (ValueError, TypeError, AttributeError) as exc:
        raise ValueError("Invalid case or assignee reference.") from exc
    if status not in _STATUSES:
        raise ValueError("Unknown case status.")
    if note is not None and (len(note) > 1000 or not note.strip()):
        raise ValueError("Review note must contain 1–1000 characters.")
    if safe_assignee:
        membership = conn.execute(
            """
            SELECT 1 FROM public.sf_tenant_memberships
            WHERE tenant_id = current_setting('app.tenant_id', true)::uuid
              AND user_id = %s AND status = 'active'
            """,
            (safe_assignee,),
        ).fetchone()
        if not membership:
            raise ValueError("Assignee must be an active member of this organization.")
    previous = conn.execute(
        """
        SELECT status, assigned_to FROM public.sf_risk_cases
        WHERE id = %s AND tenant_id = current_setting('app.tenant_id', true)::uuid
        FOR UPDATE
        """,
        (safe_case_id,),
    ).fetchone()
    if not previous:
        raise LookupError("Risk case not found in the active organization.")
    previous_status, previous_assignee = previous
    conn.execute(
        """
        UPDATE public.sf_risk_cases
        SET status = %s, assigned_to = %s, updated_at = now(),
            resolved_at = CASE WHEN %s IN ('resolved','false_positive')
                               THEN COALESCE(resolved_at, now()) ELSE NULL END
        WHERE id = %s AND tenant_id = current_setting('app.tenant_id', true)::uuid
        """,
        (status, safe_assignee, status, safe_case_id),
    )
    if previous_status != status:
        conn.execute(
            """
            INSERT INTO public.sf_risk_case_history
                (tenant_id, case_id, actor_user_id, action, from_value, to_value, note)
            VALUES (current_setting('app.tenant_id', true)::uuid, %s,
                    current_setting('app.user_id', true)::uuid, 'status_changed', %s, %s, %s)
            """,
            (safe_case_id, previous_status, status, note),
        )
    if str(previous_assignee) if previous_assignee else None != safe_assignee:
        conn.execute(
            """
            INSERT INTO public.sf_risk_case_history
                (tenant_id, case_id, actor_user_id, action, from_value, to_value)
            VALUES (current_setting('app.tenant_id', true)::uuid, %s,
                    current_setting('app.user_id', true)::uuid, 'assigned', %s, %s)
            """,
            (safe_case_id, str(previous_assignee) if previous_assignee else None, safe_assignee),
        )
    elif note is not None:
        conn.execute(
            """
            INSERT INTO public.sf_risk_case_history
                (tenant_id, case_id, actor_user_id, action, note)
            VALUES (current_setting('app.tenant_id', true)::uuid, %s,
                    current_setting('app.user_id', true)::uuid, 'note_added', %s)
            """,
            (safe_case_id, note.strip()),
        )


def list_case_history(conn, *, case_id: str, limit: int = 100) -> tuple[tuple, ...]:
    _context(conn)
    try:
        safe_case_id = str(UUID(case_id))
    except (ValueError, TypeError, AttributeError) as exc:
        raise ValueError("Invalid case reference.") from exc
    if isinstance(limit, bool) or not 1 <= limit <= 200:
        raise ValueError("History page size is out of range.")
    return tuple(conn.execute(
        """
        SELECT action, from_value, to_value, note, created_at
        FROM public.sf_risk_case_history
        WHERE case_id = %s
          AND tenant_id = current_setting('app.tenant_id', true)::uuid
        ORDER BY created_at DESC LIMIT %s
        """,
        (safe_case_id, limit),
    ).fetchall())
