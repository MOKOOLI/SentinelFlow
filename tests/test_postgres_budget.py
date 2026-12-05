from contextlib import contextmanager
from unittest.mock import Mock

import pytest

from sentinelflow.provider_budget import BudgetGuardError, BudgetPolicy, BudgetReservation
from sentinelflow.postgres_budget import PostgresBudgetGuard
from sentinelflow.tenant_access import Role


TENANT = "10000000-0000-4000-8000-000000000001"
USER = "20000000-0000-4000-8000-000000000001"


class FakeConnection:
    def __init__(self, rows=()):
        self.rows = list(rows)
        self.calls = []
    def __enter__(self):
        return self
    def __exit__(self, exc_type, exc, tb):
        return False
    def execute(self, query, params=()):
        self.calls.append((query, params))
        result = Mock()
        if "AS used_requests" in query:
            result.fetchone.return_value = self.rows.pop(0) if self.rows else (0, 0, 0, 0, 0)
        elif "SELECT status FROM public.sf_ai_budget_reservations" in query:
            result.fetchone.return_value = self.rows.pop(0) if self.rows else None
        else:
            result.fetchone.return_value = None
        return result


def factory_for(conn):
    return lambda: conn


def test_reserve_uses_verified_tenant_context_and_transaction_lock():
    conn = FakeConnection(rows=[(0, 0, 0, 0, 0)])
    guard = PostgresBudgetGuard("postgresql://unused", connect_factory=factory_for(conn))
    reservation = guard.reserve(TENANT, USER, Role.ANALYST, 100, BudgetPolicy())
    assert reservation.tenant_key == TENANT
    assert any("pg_advisory_xact_lock" in sql for sql, _ in conn.calls)
    assert any("INSERT INTO public.sf_ai_budget_reservations" in sql for sql, _ in conn.calls)


def test_reserve_blocks_when_rate_limit_is_reached():
    conn = FakeConnection(rows=[(20, 0, 0, 0, 0)])
    guard = PostgresBudgetGuard("postgresql://unused", connect_factory=factory_for(conn))
    with pytest.raises(BudgetGuardError, match="rate limit"):
        guard.reserve(TENANT, USER, Role.ANALYST, 100, BudgetPolicy())
    assert not any("INSERT INTO public.sf_ai_budget_reservations" in sql for sql, _ in conn.calls)


def test_reserve_blocks_auditor_and_invalid_tenant_before_database_access():
    conn = FakeConnection()
    guard = PostgresBudgetGuard("postgresql://unused", connect_factory=factory_for(conn))
    with pytest.raises(BudgetGuardError, match="auditors"):
        guard.reserve(TENANT, USER, Role.AUDITOR, 100, BudgetPolicy())
    with pytest.raises(BudgetGuardError, match="verified tenant"):
        guard.reserve("tenant-from-form", USER, Role.ANALYST, 100, BudgetPolicy())
    assert not conn.calls


def test_settlement_charges_estimate_when_usage_is_unavailable():
    conn = FakeConnection(rows=[("pending",)])
    guard = PostgresBudgetGuard("postgresql://unused", connect_factory=factory_for(conn))
    reservation = BudgetReservation("30000000-0000-4000-8000-000000000001", TENANT, 150, 1.0)
    guard.settle(reservation, TENANT, USER, Role.ANALYST, actual_tokens=None)
    insert = [call for call in conn.calls if "INSERT INTO public.sf_ai_budget_usage" in call[0]]
    assert insert[0][1] == (TENANT, reservation.reservation_id, 150)


def test_settlement_rejects_cross_tenant_reservation():
    conn = FakeConnection()
    guard = PostgresBudgetGuard("postgresql://unused", connect_factory=factory_for(conn))
    reservation = BudgetReservation("30000000-0000-4000-8000-000000000001", TENANT, 150, 1.0)
    with pytest.raises(BudgetGuardError, match="tenant mismatch"):
        guard.settle(reservation, "40000000-0000-4000-8000-000000000001", USER, Role.ANALYST)
    assert not conn.calls
