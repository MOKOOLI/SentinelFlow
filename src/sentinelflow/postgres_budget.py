"""Shared PostgreSQL-backed AI budget reservations.

All mutating operations take a transaction-scoped advisory lock per tenant,
then evaluate and update usage in the same transaction. The database migration
must be applied before this backend can be used. Errors fail closed.
"""
from __future__ import annotations

import os
from uuid import UUID, uuid4

from sentinelflow.tenant_access import Role
from sentinelflow.tenant_db import set_tenant_context

from sentinelflow.provider_budget import BudgetGuardError, BudgetPolicy, BudgetReservation


class PostgresBudgetGuard:
    """Cross-process budget guard backed by PostgreSQL and tenant RLS."""

    RESERVATION_TTL_SECONDS = 900

    def __init__(self, database_url: str | None = None, connect_factory=None):
        self._database_url = (database_url or os.getenv("DATABASE_URL", "")).strip()
        self._connect_factory = connect_factory

    def _connect(self):
        if not self._database_url and self._connect_factory is None:
            raise BudgetGuardError("Persistent AI budget ledger is not configured; external requests are blocked.")
        try:
            if self._connect_factory is not None:
                return self._connect_factory()
            import psycopg
            return psycopg.connect(self._database_url, connect_timeout=5)
        except Exception:
            raise BudgetGuardError("Persistent AI budget ledger is unavailable; external requests are blocked.") from None

    @staticmethod
    def _verified_ids(tenant_id: str, user_id: str, role: Role) -> tuple[str, str, Role]:
        try:
            safe_tenant = str(UUID(tenant_id))
            safe_user = str(UUID(user_id))
            safe_role = Role(role)
        except (ValueError, TypeError, AttributeError) as exc:
            raise BudgetGuardError("A verified tenant membership is required for persistent AI budgeting.") from exc
        if safe_role == Role.AUDITOR:
            raise BudgetGuardError("Read-only auditors cannot initiate external AI requests.")
        return safe_tenant, safe_user, safe_role

    @staticmethod
    def _scope(conn, tenant_id: str, user_id: str, role: Role) -> None:
        set_tenant_context(conn, user_id=user_id, tenant_id=tenant_id, role=role)
        conn.execute(
            "SELECT pg_advisory_xact_lock(hashtextextended(%s, 0))",
            (tenant_id,),
        )

    def reserve(
        self,
        tenant_id: str,
        user_id: str,
        role: Role,
        estimated_tokens: int,
        policy: BudgetPolicy,
    ) -> BudgetReservation:
        safe_tenant, safe_user, safe_role = self._verified_ids(tenant_id, user_id, role)
        if not isinstance(estimated_tokens, int) or isinstance(estimated_tokens, bool) or estimated_tokens <= 0:
            raise BudgetGuardError("A positive token reservation is required.")
        if estimated_tokens > policy.token_budget_30d:
            raise BudgetGuardError("This request exceeds the configured 30-day token budget.")
        reservation_id = uuid4()
        try:
            with self._connect() as conn:
                self._scope(conn, safe_tenant, safe_user, safe_role)
                counts = conn.execute(
                    """
                    SELECT
                      (SELECT count(*) FROM public.sf_ai_budget_usage
                       WHERE tenant_id = %s AND occurred_at >= now() - (%s * interval '1 second')) AS used_requests,
                      (SELECT count(*) FROM public.sf_ai_budget_reservations
                       WHERE tenant_id = %s AND status = 'pending'
                         AND expires_at > now()
                         AND created_at >= now() - (%s * interval '1 second')) AS pending_requests,
                      (SELECT COALESCE(sum(token_count), 0) FROM public.sf_ai_budget_usage
                       WHERE tenant_id = %s AND occurred_at >= now() - interval '30 days') AS used_tokens,
                      (SELECT COALESCE(sum(reserved_tokens), 0) FROM public.sf_ai_budget_reservations
                       WHERE tenant_id = %s AND status = 'pending' AND expires_at > now()) AS pending_tokens,
                      (SELECT count(*) FROM public.sf_ai_budget_reservations
                       WHERE tenant_id = %s AND status = 'pending' AND expires_at > now()) AS active_requests
                    """,
                    (
                        safe_tenant, policy.window_seconds,
                        safe_tenant, policy.window_seconds,
                        safe_tenant, safe_tenant, safe_tenant,
                    ),
                ).fetchone()
                used_requests, pending_requests, used_tokens, pending_tokens, active = counts
                if used_requests + pending_requests >= policy.max_requests:
                    raise BudgetGuardError("Tenant AI request rate limit reached. Try again later.")
                if active >= policy.max_concurrent:
                    raise BudgetGuardError("Tenant AI concurrency limit reached. Wait for the active request.")
                if used_tokens + pending_tokens + estimated_tokens > policy.token_budget_30d:
                    raise BudgetGuardError("Tenant 30-day AI token budget is exhausted.")
                conn.execute(
                    """
                    INSERT INTO public.sf_ai_budget_reservations
                        (reservation_id, tenant_id, reserved_tokens, expires_at)
                    VALUES (%s, %s, %s, now() + (%s * interval '1 second'))
                    """,
                    (str(reservation_id), safe_tenant, estimated_tokens, self.RESERVATION_TTL_SECONDS),
                )
            # The transaction commits before the provider call starts.
            from time import time
            return BudgetReservation(str(reservation_id), safe_tenant, estimated_tokens, time())
        except BudgetGuardError:
            raise
        except Exception:
            raise BudgetGuardError("Persistent AI budget reservation failed; external requests are blocked.") from None

    def settle(
        self,
        reservation: BudgetReservation,
        tenant_id: str,
        user_id: str,
        role: Role,
        actual_tokens: int | None = None,
    ) -> None:
        safe_tenant, safe_user, safe_role = self._verified_ids(tenant_id, user_id, role)
        if reservation.tenant_key != safe_tenant:
            raise BudgetGuardError("Budget reservation tenant mismatch.")
        charged = reservation.reserved_tokens
        if isinstance(actual_tokens, int) and not isinstance(actual_tokens, bool) and actual_tokens >= 0:
            charged = actual_tokens
        try:
            with self._connect() as conn:
                self._scope(conn, safe_tenant, safe_user, safe_role)
                row = conn.execute(
                    """
                    SELECT status FROM public.sf_ai_budget_reservations
                    WHERE reservation_id = %s AND tenant_id = %s FOR UPDATE
                    """,
                    (reservation.reservation_id, safe_tenant),
                ).fetchone()
                if not row or row[0] != "pending":
                    raise BudgetGuardError("AI budget reservation is no longer active.")
                conn.execute(
                    """
                    UPDATE public.sf_ai_budget_reservations
                    SET status = 'settled', settled_at = now()
                    WHERE reservation_id = %s AND tenant_id = %s AND status = 'pending'
                    """,
                    (reservation.reservation_id, safe_tenant),
                )
                conn.execute(
                    """
                    INSERT INTO public.sf_ai_budget_usage
                        (tenant_id, reservation_id, token_count)
                    VALUES (%s, %s, %s)
                    """,
                    (safe_tenant, reservation.reservation_id, charged),
                )
        except BudgetGuardError:
            raise
        except Exception:
            raise BudgetGuardError("Persistent AI usage settlement failed; contact an administrator.") from None

    def snapshot(self, tenant_id: str, user_id: str, role: Role, policy: BudgetPolicy) -> dict[str, int]:
        safe_tenant, safe_user, safe_role = self._verified_ids(tenant_id, user_id, role)
        try:
            with self._connect() as conn:
                set_tenant_context(conn, user_id=safe_user, tenant_id=safe_tenant, role=safe_role)
                row = conn.execute(
                    """
                    SELECT
                      (SELECT count(*) FROM public.sf_ai_budget_usage
                       WHERE tenant_id = %s AND occurred_at >= now() - (%s * interval '1 second')) +
                      (SELECT count(*) FROM public.sf_ai_budget_reservations
                       WHERE tenant_id = %s AND status = 'pending' AND expires_at > now()
                         AND created_at >= now() - (%s * interval '1 second')) AS requests_in_window,
                      (SELECT COALESCE(sum(token_count), 0) FROM public.sf_ai_budget_usage
                       WHERE tenant_id = %s AND occurred_at >= now() - interval '30 days') AS tokens_used,
                      (SELECT COALESCE(sum(reserved_tokens), 0) FROM public.sf_ai_budget_reservations
                       WHERE tenant_id = %s AND status = 'pending' AND expires_at > now()) AS tokens_reserved,
                      (SELECT count(*) FROM public.sf_ai_budget_reservations
                       WHERE tenant_id = %s AND status = 'pending' AND expires_at > now()) AS active_requests
                    """,
                    (
                        safe_tenant, policy.window_seconds,
                        safe_tenant, policy.window_seconds,
                        safe_tenant, safe_tenant, safe_tenant,
                    ),
                ).fetchone()
            return dict(zip(
                ("requests_in_window", "tokens_used_30d", "tokens_reserved", "active_requests"),
                (int(value) for value in row),
            ))
        except Exception:
            raise BudgetGuardError("Persistent AI budget ledger is unavailable; no unverified usage snapshot is shown.") from None
